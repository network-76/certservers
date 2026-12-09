/*
 * 中文模块说明：本地管理账号认证应用服务。
 * 登录用例拥有 READ COMMITTED 事务；凭据查询锁定账号/主体行，所有状态更新在同一事务完成。
 * 未知账号执行虚拟密码记录验证，失败计数提交后才向调用方返回统一认证失败。
 */
#include "certservers/modules/identity/application/local_authentication.h"

#include "certservers/modules/identity/password_hash.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/modules/identity/ports/password_hasher.h"
#include "certservers/modules/identity/ports/auth_credential.h"
#include "certservers/modules/identity/ports/auth_query.h"
#include "principal_internal.h"

#include "certservers/modules/crypto/ports/crypto_provider.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CIS_LOCAL_AUTH_HASH_MAX 512U
#define CIS_LOCAL_AUTH_PASSWORD_MAX 1024U

struct cis_local_auth_service {
    cis_db_t *db;
    cis_password_hash_config_t policy;
    uint32_t failure_threshold;
    uint32_t lock_seconds;
    char dummy_hash[CIS_LOCAL_AUTH_HASH_MAX + 1U];
    size_t dummy_hash_length;
};

typedef struct {
    uint64_t principal_id;
    uint8_t principal_enabled;
    uint8_t account_status;
    uint8_t locked_now;
    char password_hash[CIS_LOCAL_AUTH_HASH_MAX + 1U];
    size_t password_hash_length;
} local_credential_copy_t;

typedef struct {
    uint8_t enabled;
    uint64_t authz_version;
} local_principal_state_t;

/* 设置认证应用服务统一错误码和消息键。 */
static void local_auth_error(cis_error_t *error, cis_status_t status,
                             const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 复制凭据行；Repository 的哈希视图在回调结束后即失效。 */
static cis_status_t local_auth_copy_credential(
    const cis_auth_credential_record_t *record, void *user_data,
    cis_error_t *error)
{
    local_credential_copy_t *copy = (local_credential_copy_t *)user_data;
    (void)error;
    if (record == NULL || copy == NULL || record->password_hash.data == NULL ||
        record->password_hash.len == 0U ||
        record->password_hash.len > CIS_LOCAL_AUTH_HASH_MAX) {
        local_auth_error(error, CIS_ERR_INTEGRITY,
                         "auth.local_credential_invalid");
        return CIS_ERR_INTEGRITY;
    }
    copy->principal_id = record->principal_id;
    copy->principal_enabled = record->principal_enabled;
    copy->account_status = record->account_status;
    copy->locked_now = record->locked_now;
    memcpy(copy->password_hash, record->password_hash.data,
           record->password_hash.len);
    copy->password_hash[record->password_hash.len] = '\0';
    copy->password_hash_length = record->password_hash.len;
    return CIS_OK;
}

/* 读取主体当前启用状态和授权版本，供认证成功后签发不透明句柄。 */
static cis_status_t local_auth_copy_principal(
    const cis_auth_principal_record_t *record, void *user_data,
    cis_error_t *error)
{
    local_principal_state_t *state = (local_principal_state_t *)user_data;
    if (record == NULL || state == NULL || record->id == 0U) {
        local_auth_error(error, CIS_ERR_INTEGRITY,
                         "auth.local_principal_invalid");
        return CIS_ERR_INTEGRITY;
    }
    state->enabled = record->enabled;
    state->authz_version = record->authz_version;
    return CIS_OK;
}

/* 返回统一认证失败，不区分账号不存在、密码错误、禁用或临时锁定。 */
static cis_status_t local_auth_denied(cis_error_t *error)
{
    local_auth_error(error, CIS_ERR_PERMISSION_DENIED,
                     "auth.local.invalid_credentials");
    return CIS_ERR_PERMISSION_DENIED;
}

/* 生成认证服务实例，并预先创建随机虚拟凭据用于未知账号的等成本验证。 */
cis_status_t cis_local_auth_service_create(
    cis_db_t *db, const cis_password_hash_config_t *password_policy,
    uint32_t failure_threshold, uint32_t lock_seconds,
    cis_local_auth_service_t **out_service, cis_error_t *out_error)
{
    cis_local_auth_service_t *service;
    uint8_t dummy_password[32];
    cis_status_t status;
    if (out_service != NULL) *out_service = NULL;
    memset(dummy_password, 0, sizeof(dummy_password));
    if (db == NULL || password_policy == NULL || failure_threshold == 0U ||
        lock_seconds == 0U || out_service == NULL) {
        local_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth.local_service_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service = (cis_local_auth_service_t *)calloc(1U, sizeof(*service));
    if (service == NULL) {
        local_auth_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                         "auth.local_service_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    service->db = db;
    service->policy = *password_policy;
    service->failure_threshold = failure_threshold;
    service->lock_seconds = lock_seconds;
    if (cis_crypto_random_bytes(dummy_password, sizeof(dummy_password), out_error) != CIS_OK) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        local_auth_error(out_error, status, "auth.local_random_unavailable");
        goto failure;
    }
    status = cis_password_hash_record_create(&service->policy,
        (cis_bytes_view_t){dummy_password, sizeof(dummy_password)},
        service->dummy_hash, sizeof(service->dummy_hash),
        &service->dummy_hash_length, out_error);
    if (status != CIS_OK) goto failure;
    if (service->dummy_hash_length == 0U ||
        service->dummy_hash_length > CIS_LOCAL_AUTH_HASH_MAX) {
        status = CIS_ERR_INTEGRITY;
        local_auth_error(out_error, status, "auth.local_dummy_hash_invalid");
        goto failure;
    }
    cis_crypto_secure_clear(dummy_password, sizeof(dummy_password));
    *out_service = service;
    local_auth_error(out_error, CIS_OK, "ok");
    return CIS_OK;

failure:
    cis_crypto_secure_clear(dummy_password, sizeof(dummy_password));
    cis_crypto_secure_clear(service, sizeof(*service));
    free(service);
    return status;
}

/* 销毁服务并清理内存中的虚拟凭据记录。 */
void cis_local_auth_service_destroy(cis_local_auth_service_t *service)
{
    if (service == NULL) return;
    cis_crypto_secure_clear(service, sizeof(*service));
    free(service);
}

/* 执行本地管理账号认证，失败计数和成功状态更新均由本用例提交事务。 */
cis_status_t cis_local_authenticate(
    cis_local_auth_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_auth_principal_t **out_principal,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    local_credential_copy_t credential;
    local_principal_state_t principal_state = {0U, 0U};
    cis_auth_principal_t *principal = NULL;
    uint8_t matches = 0U, needs_rehash = 0U;
    uint32_t failed_count = 0U;
    uint8_t locked = 0U;
    char upgraded_hash[CIS_LOCAL_AUTH_HASH_MAX + 1U];
    size_t upgraded_length = 0U;
    cis_status_t status;

    memset(&credential, 0, sizeof(credential));
    memset(upgraded_hash, 0, sizeof(upgraded_hash));
    if (out_principal != NULL) *out_principal = NULL;
    if (service == NULL || out_principal == NULL || login_name.data == NULL ||
        login_name.len == 0U || login_name.len > 128U ||
        memchr(login_name.data, '\0', login_name.len) != NULL ||
        password.data == NULL || password.len == 0U ||
        password.len > CIS_LOCAL_AUTH_PASSWORD_MAX) {
        local_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth.local_login_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) return status;

    status = cis_auth_credential_repository_find_for_update(
        txn, login_name, local_auth_copy_credential, &credential, out_error);
    if (status == CIS_ERR_NOT_FOUND) {
        /* 未知登录名也执行同算法、同参数的派生验证，降低账号枚举时序差异。 */
        status = cis_password_hash_record_verify(
            (cis_str_view_t){service->dummy_hash, service->dummy_hash_length},
            password, &service->policy, &matches, &needs_rehash, out_error);
        if (status == CIS_OK) status = cis_db_txn_commit(txn, out_error);
        if (status == CIS_OK) status = local_auth_denied(out_error);
        goto cleanup;
    }
    if (status != CIS_OK) goto rollback;

    status = cis_password_hash_record_verify(
        (cis_str_view_t){credential.password_hash, credential.password_hash_length},
        password, &service->policy, &matches, &needs_rehash, out_error);
    if (status != CIS_OK) goto rollback;

    if (matches == 0U) {
        if (credential.principal_enabled != 0U &&
            credential.account_status != 2U && credential.locked_now == 0U) {
            status = cis_auth_credential_repository_record_failure(
                txn, credential.principal_id, service->failure_threshold,
                service->lock_seconds, &failed_count, &locked, out_error);
            if (status != CIS_OK) goto rollback;
        }
        status = cis_db_txn_commit(txn, out_error);
        if (status == CIS_OK) status = local_auth_denied(out_error);
        goto cleanup;
    }

    if (credential.principal_enabled == 0U || credential.account_status == 2U ||
        credential.locked_now != 0U) {
        status = cis_db_txn_commit(txn, out_error);
        if (status == CIS_OK) status = local_auth_denied(out_error);
        goto cleanup;
    }

    status = cis_auth_credential_repository_record_success(
        txn, credential.principal_id, out_error);
    if (status != CIS_OK) goto rollback;

    if (needs_rehash != 0U) {
        status = cis_password_hash_record_create(&service->policy, password,
            upgraded_hash, sizeof(upgraded_hash), &upgraded_length, out_error);
        if (status != CIS_OK) goto rollback;
        if (upgraded_length == 0U || upgraded_length > CIS_LOCAL_AUTH_HASH_MAX) {
            status = CIS_ERR_INTEGRITY;
            local_auth_error(out_error, status, "auth.local_upgraded_hash_invalid");
            goto rollback;
        }
        status = cis_auth_credential_repository_update_password_hash(
            txn, credential.principal_id,
            (cis_str_view_t){credential.password_hash, credential.password_hash_length},
            (cis_str_view_t){upgraded_hash, upgraded_length}, out_error);
        if (status != CIS_OK) goto rollback;
    }

    status = cis_auth_repository_get_principal(
        txn, credential.principal_id, local_auth_copy_principal,
        &principal_state, out_error);
    if (status != CIS_OK) goto rollback;
    if (principal_state.enabled == 0U) {
        status = CIS_ERR_INVALID_STATE;
        local_auth_error(out_error, status, "auth.local_principal_disabled");
        goto rollback;
    }
    status = cis_auth_principal_create_internal(
        credential.principal_id, principal_state.authz_version,
        &principal, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    if (status != CIS_OK) goto cleanup;
    *out_principal = principal;
    principal = NULL;
    local_auth_error(out_error, CIS_OK, "ok");
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (principal != NULL) cis_auth_principal_release(principal);
    if (txn != NULL) cis_db_txn_destroy(txn);
    cis_crypto_secure_clear(&credential, sizeof(credential));
    cis_crypto_secure_clear(upgraded_hash, sizeof(upgraded_hash));
    return status;
}


/* 按服务端当前密码策略生成新管理账号哈希，不向调用方暴露派生算法细节。 */
cis_status_t cis_local_auth_hash_password(
    cis_local_auth_service_t *service, cis_bytes_view_t password,
    char *out_hash, size_t hash_capacity, size_t *out_hash_length,
    cis_error_t *out_error)
{
    cis_status_t status;
    if (out_hash_length != NULL) *out_hash_length = 0U;
    if (out_hash != NULL && hash_capacity > 0U) out_hash[0] = '\0';
    if (service == NULL || out_hash == NULL || out_hash_length == NULL ||
        hash_capacity == 0U || password.data == NULL || password.len == 0U ||
        password.len > CIS_LOCAL_AUTH_PASSWORD_MAX) {
        local_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth.local_password_hash_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_password_hash_record_create(&service->policy, password,
        out_hash, hash_capacity, out_hash_length, out_error);
    if (status != CIS_OK) {
        cis_crypto_secure_clear(out_hash, hash_capacity);
        *out_hash_length = 0U;
    }
    return status;
}
