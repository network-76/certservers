#define _POSIX_C_SOURCE 200809L

/*
 * 中文模块说明：首次管理员安全初始化应用服务。
 * 随机生成独立本地主体标识，使用当前密码策略派生凭据，并在单个 READ COMMITTED 事务中
 * 创建主体、管理账号和全局管理员角色；数据库不为空时拒绝再次初始化。
 */
#include "certservers/application/admin_bootstrap.h"

#include "certservers/auth/password_hash.h"
#include "certservers/modules/identity/ports/auth.h"
#include "certservers/modules/audit/ports/audit.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CIS_ADMIN_BOOTSTRAP_HASH_MAX 512U
#define CIS_ADMIN_BOOTSTRAP_PASSWORD_MAX 1024U

/* 设置首次管理员初始化的错误码和消息键。 */
static void admin_bootstrap_app_error(cis_error_t *error,
                                      cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 将 16 字节随机标识编码为 32 位小写十六进制字符串。 */
static void admin_bootstrap_encode_id(const uint8_t raw[16], char output[33])
{
    static const char hex[] = "0123456789abcdef";
    size_t index;
    for (index = 0U; index < 16U; ++index) {
        output[index * 2U] = hex[raw[index] >> 4U];
        output[index * 2U + 1U] = hex[raw[index] & 0x0fU];
    }
    output[32] = '\0';
}

/* 安全创建首位本地管理员；密码明文不会进入 Repository 或日志。 */
cis_status_t cis_admin_bootstrap_first(
    cis_db_t *db, const cis_password_hash_config_t *password_policy,
    cis_str_view_t login_name, cis_bytes_view_t password,
    cis_str_view_t display_name, uint64_t *out_principal_id,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    static const cis_str_view_t local_namespace = {"local", 5U};
    cis_db_txn_t *txn = NULL;
    cis_auth_principal_input_t principal_input;
    uint8_t random_id[16] = {0};
    char external_id[33] = {0};
    char password_hash[CIS_ADMIN_BOOTSTRAP_HASH_MAX + 1U] = {0};
    size_t password_hash_length = 0U;
    cis_status_t status;

    if (out_principal_id != NULL) *out_principal_id = 0U;
    if (db == NULL || password_policy == NULL || out_principal_id == NULL ||
        login_name.data == NULL || login_name.len == 0U ||
        login_name.len > 128U || memchr(login_name.data, '\0', login_name.len) != NULL ||
        password.data == NULL || password.len < 12U ||
        password.len > CIS_ADMIN_BOOTSTRAP_PASSWORD_MAX ||
        (display_name.data == NULL && display_name.len != 0U) ||
        display_name.len > 128U ||
        (display_name.data != NULL && memchr(display_name.data, '\0', display_name.len) != NULL)) {
        admin_bootstrap_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                                  "admin_bootstrap.invalid_input");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    if (RAND_bytes(random_id, sizeof(random_id)) != 1) {
        admin_bootstrap_app_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                  "admin_bootstrap.random_unavailable");
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        goto cleanup;
    }
    admin_bootstrap_encode_id(random_id, external_id);
    status = cis_password_hash_record_create(
        password_policy, password, password_hash, sizeof(password_hash),
        &password_hash_length, out_error);
    if (status != CIS_OK) goto cleanup;
    if (password_hash_length == 0U || password_hash_length > CIS_ADMIN_BOOTSTRAP_HASH_MAX) {
        admin_bootstrap_app_error(out_error, CIS_ERR_INTEGRITY,
                                  "admin_bootstrap.password_hash_invalid");
        status = CIS_ERR_INTEGRITY;
        goto cleanup;
    }

    memset(&principal_input, 0, sizeof(principal_input));
    principal_input.type = CIS_AUTH_PRINCIPAL_LOCAL_ADMIN;
    principal_input.identity_namespace = local_namespace;
    principal_input.external_subject_id = (cis_str_view_t){external_id, 32U};
    principal_input.display_name = display_name;

    status = cis_db_txn_begin(db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_repository_bootstrap_first_admin(
        txn, &principal_input, login_name,
        (cis_str_view_t){password_hash, password_hash_length},
        out_principal_id, out_error);
    if (status != CIS_OK) {
        (void)cis_db_txn_rollback(txn, NULL);
        goto cleanup;
    }
    /* 首位管理员创建成功事件与主体/账号/角色写入同事务提交。 */
    {
        struct timespec now;
        char object_id[32];
        cis_audit_event_t event;
        uint64_t event_id = 0U;
        if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
            status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
            admin_bootstrap_app_error(out_error, status,
                                      "admin_bootstrap.clock_unavailable");
            (void)cis_db_txn_rollback(txn, NULL);
            goto cleanup;
        }
        (void)snprintf(object_id, sizeof(object_id), "%llu",
                       (unsigned long long)*out_principal_id);
        memset(&event, 0, sizeof(event));
        event.occurred_at_utc_ms = (cis_timestamp_t)now.tv_sec * 1000 +
                                   (cis_timestamp_t)(now.tv_nsec / 1000000L);
        event.actor_type = CIS_AUDIT_ACTOR_SYSTEM_TASK;
        event.actor_id = (cis_str_view_t){"cis-admin-init", 14U};
        event.action_code = (cis_str_view_t){"admin.bootstrap", 15U};
        event.object_type = (cis_str_view_t){"auth_principal", 14U};
        event.object_id = (cis_str_view_t){object_id, strlen(object_id)};
        event.result_code = CIS_AUDIT_RESULT_SUCCESS;
        status = cis_audit_append_event(txn, &event, &event_id, out_error);
        OPENSSL_cleanse(object_id, sizeof(object_id));
        if (status != CIS_OK) {
            (void)cis_db_txn_rollback(txn, NULL);
            goto cleanup;
        }
    }
    status = cis_db_txn_commit(txn, out_error);
    if (status != CIS_OK) *out_principal_id = 0U;
    else admin_bootstrap_app_error(out_error, CIS_OK, "ok");

cleanup:
    if (txn != NULL) cis_db_txn_destroy(txn);
    OPENSSL_cleanse(random_id, sizeof(random_id));
    OPENSSL_cleanse(external_id, sizeof(external_id));
    OPENSSL_cleanse(password_hash, sizeof(password_hash));
    return status;
}
