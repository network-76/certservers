#define _POSIX_C_SOURCE 200809L

/*
 * 中文模块说明：认证会话应用服务。
 * 本模块负责令牌随机生成、十六进制编码、SHA-256 摘要、会话验证/续期和撤销。
 * Repository 仅保存摘要；主体句柄只在会话验证成功后由服务端内部工厂创建。
 */
#include "certservers/application/auth_session.h"

#include "certservers/repository/auth_session.h"
#include "certservers/repository/audit.h"
#include "certservers/repository/auth_query.h"
#include "principal_internal.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SESSION_TOKEN_BYTES 32U
#define SESSION_HASH_BYTES 32U

struct cis_auth_session_service {
    cis_db_t *db;
    uint32_t idle_timeout_seconds;
    uint32_t absolute_timeout_seconds;
};

typedef struct {
    uint8_t enabled;
    uint8_t principal_type;
    uint64_t authz_version;
} session_principal_state_t;

/* 设置会话应用服务错误码和稳定消息键。 */
static void session_app_error(cis_error_t *error, cis_status_t status,
                              const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 统一对外认证失败语义，不暴露会话不存在、过期或已撤销的区别。 */
static cis_status_t session_app_denied(cis_error_t *error)
{
    session_app_error(error, CIS_ERR_PERMISSION_DENIED,
                      "auth_session.invalid_session");
    return CIS_ERR_PERMISSION_DENIED;
}

/* 将 32 字节随机令牌编码为固定长度小写十六进制文本。 */
static void session_token_encode(const uint8_t token[SESSION_TOKEN_BYTES],
                                 char output[CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0U; i < SESSION_TOKEN_BYTES; ++i) {
        output[i * 2U] = digits[token[i] >> 4U];
        output[i * 2U + 1U] = digits[token[i] & 0x0fU];
    }
    output[CIS_AUTH_SESSION_TOKEN_HEX_LENGTH] = '\0';
}

/* 严格解析 64 位十六进制令牌；拒绝空白、前缀和额外字符。 */
static int session_token_decode(cis_str_view_t input,
                                uint8_t output[SESSION_TOKEN_BYTES])
{
    size_t i;
    if (input.data == NULL || input.len != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH ||
        memchr(input.data, '\0', input.len) != NULL) return 0;
    for (i = 0U; i < SESSION_TOKEN_BYTES; ++i) {
        unsigned char high = (unsigned char)input.data[i * 2U];
        unsigned char low = (unsigned char)input.data[i * 2U + 1U];
        unsigned int h, l;
        if (high >= '0' && high <= '9') h = high - '0';
        else if (high >= 'a' && high <= 'f') h = high - 'a' + 10U;
        else if (high >= 'A' && high <= 'F') h = high - 'A' + 10U;
        else return 0;
        if (low >= '0' && low <= '9') l = low - '0';
        else if (low >= 'a' && low <= 'f') l = low - 'a' + 10U;
        else if (low >= 'A' && low <= 'F') l = low - 'A' + 10U;
        else return 0;
        output[i] = (uint8_t)((h << 4U) | l);
    }
    return 1;
}

/* 对原始令牌计算 SHA-256；数据库只接收该摘要，不接收令牌明文。 */
static cis_status_t session_token_digest(
    const uint8_t token[SESSION_TOKEN_BYTES],
    uint8_t digest[SESSION_HASH_BYTES], cis_error_t *error)
{
    unsigned int digest_length = 0U;
    if (EVP_Digest(token, SESSION_TOKEN_BYTES, digest, &digest_length,
                   EVP_sha256(), NULL) != 1 || digest_length != SESSION_HASH_BYTES) {
        OPENSSL_cleanse(digest, SESSION_HASH_BYTES);
        session_app_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                          "auth_session.digest_unavailable");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    return CIS_OK;
}

/* 复制主体查询结果，避免保留 Repository 回调期间有效的数据库视图。 */
static cis_status_t session_copy_principal(
    const cis_auth_principal_record_t *record, void *user_data,
    cis_error_t *error)
{
    session_principal_state_t *state = (session_principal_state_t *)user_data;
    if (record == NULL || state == NULL || record->id == 0U ||
        record->principal_type < 1U || record->principal_type > 3U ||
        record->enabled > 1U) {
        session_app_error(error, CIS_ERR_INTEGRITY,
                          "auth_session.invalid_principal_record");
        return CIS_ERR_INTEGRITY;
    }
    state->enabled = record->enabled;
    state->principal_type = record->principal_type;
    state->authz_version = record->authz_version;
    return CIS_OK;
}

/* 验证认证方式与主体类型对应，禁止用本地密码会话冒充目录身份。 */
static int session_authn_matches_principal(uint8_t method, uint8_t type)
{
    return (method == 1U && type == 1U) ||
           (method == 2U && type == 2U);
}

/* 创建会话服务并校验空闲超时与绝对有效期之间的关系。 */
cis_status_t cis_auth_session_service_create(
    cis_db_t *db, uint32_t idle_timeout_seconds,
    uint32_t absolute_timeout_seconds,
    cis_auth_session_service_t **out_service, cis_error_t *out_error)
{
    cis_auth_session_service_t *service;
    if (out_service != NULL) *out_service = NULL;
    if (db == NULL || out_service == NULL || idle_timeout_seconds == 0U ||
        absolute_timeout_seconds == 0U ||
        idle_timeout_seconds > absolute_timeout_seconds) {
        session_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "auth_session.invalid_service_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service = (cis_auth_session_service_t *)calloc(1U, sizeof(*service));
    if (service == NULL) {
        session_app_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                          "auth_session.service_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    service->db = db;
    service->idle_timeout_seconds = idle_timeout_seconds;
    service->absolute_timeout_seconds = absolute_timeout_seconds;
    *out_service = service;
    session_app_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 销毁会话服务配置对象，不触碰数据库中的会话记录。 */
void cis_auth_session_service_destroy(cis_auth_session_service_t *service)
{
    if (service == NULL) return;
    OPENSSL_cleanse(service, sizeof(*service));
    free(service);
}

/* 为已认证主体创建随机会话，并仅在数据库提交成功后向调用方交付令牌。 */
cis_status_t cis_auth_session_create(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal, uint8_t authn_method,
    cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    session_principal_state_t state = {0U, 0U, 0U};
    uint8_t token[SESSION_TOKEN_BYTES] = {0};
    uint8_t digest[SESSION_HASH_BYTES] = {0};
    char encoded[CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE] = {0};
    uint64_t principal_id = 0U, authz_version = 0U, session_id = 0U;
    cis_status_t status;
    if (out_token_length != NULL) *out_token_length = 0U;
    if (out_token != NULL && token_capacity > 0U) out_token[0] = '\0';
    if (service == NULL || principal == NULL || out_token == NULL ||
        out_token_length == NULL || token_capacity < CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE ||
        authn_method < 1U || authn_method > 2U ||
        (client_metadata.data == NULL && client_metadata.len != 0U) ||
        client_metadata.len > 512U ||
        (client_metadata.data != NULL &&
         memchr(client_metadata.data, '\0', client_metadata.len) != NULL)) {
        session_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "auth_session.invalid_create_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_auth_principal_snapshot_internal(
        principal, &principal_id, &authz_version, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_repository_get_principal_for_update(
        txn, principal_id, session_copy_principal, &state, out_error);
    if (status != CIS_OK) goto rollback;
    if (state.enabled == 0U || state.authz_version != authz_version ||
        !session_authn_matches_principal(authn_method, state.principal_type)) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    if (RAND_bytes(token, sizeof(token)) != 1) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        session_app_error(out_error, status, "auth_session.random_unavailable");
        goto rollback;
    }
    status = session_token_digest(token, digest, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_auth_session_repository_create(
        txn, (cis_bytes_view_t){digest, sizeof(digest)}, principal_id,
        authz_version, authn_method, service->idle_timeout_seconds,
        service->absolute_timeout_seconds, client_metadata, &session_id,
        out_error);
    if (status != CIS_OK) goto rollback;
    /* 登录成功审计与会话创建使用同一事务，审计写入失败则不签发会话。 */
    {
        struct timespec now;
        char actor_id[32], session_object_id[32];
        cis_audit_event_t event;
        uint64_t event_id = 0U;
        if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
            status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
            session_app_error(out_error, status, "auth_session.audit_clock_unavailable");
            goto rollback;
        }
        (void)snprintf(actor_id, sizeof(actor_id), "%llu",
                       (unsigned long long)principal_id);
        (void)snprintf(session_object_id, sizeof(session_object_id), "%llu",
                       (unsigned long long)session_id);
        memset(&event, 0, sizeof(event));
        event.occurred_at_utc_ms = (cis_timestamp_t)now.tv_sec * 1000 +
                                   (cis_timestamp_t)(now.tv_nsec / 1000000L);
        event.actor_type = CIS_AUDIT_ACTOR_USER;
        event.actor_id = (cis_str_view_t){actor_id, strlen(actor_id)};
        event.action_code = (cis_str_view_t){"auth.session.created", 20U};
        event.object_type = (cis_str_view_t){"auth_session", 12U};
        event.object_id = (cis_str_view_t){session_object_id,
                                           strlen(session_object_id)};
        event.result_code = CIS_AUDIT_RESULT_SUCCESS;
        status = cis_audit_append_event(txn, &event, &event_id, out_error);
        OPENSSL_cleanse(actor_id, sizeof(actor_id));
        OPENSSL_cleanse(session_object_id, sizeof(session_object_id));
        if (status != CIS_OK) goto rollback;
    }
    status = cis_db_txn_commit(txn, out_error);
    if (status != CIS_OK) goto cleanup;
    session_token_encode(token, encoded);
    memcpy(out_token, encoded, sizeof(encoded));
    *out_token_length = CIS_AUTH_SESSION_TOKEN_HEX_LENGTH;
    session_app_error(out_error, CIS_OK, "ok");
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (txn != NULL) cis_db_txn_destroy(txn);
    OPENSSL_cleanse(token, sizeof(token));
    OPENSSL_cleanse(digest, sizeof(digest));
    OPENSSL_cleanse(encoded, sizeof(encoded));
    return status;
}

/* 验证会话状态和主体授权版本；每次请求返回独立句柄并更新空闲截止时间。 */
cis_status_t cis_auth_session_authenticate(
    cis_auth_session_service_t *service, cis_str_view_t token,
    cis_auth_principal_t **out_principal, cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    cis_auth_session_record_t session;
    session_principal_state_t state = {0U, 0U, 0U};
    cis_auth_principal_t *principal = NULL;
    uint8_t raw_token[SESSION_TOKEN_BYTES] = {0};
    uint8_t digest[SESSION_HASH_BYTES] = {0};
    cis_status_t status;
    if (out_principal != NULL) *out_principal = NULL;
    if (service == NULL || out_principal == NULL ||
        !session_token_decode(token, raw_token))
        return session_app_denied(out_error);
    status = session_token_digest(raw_token, digest, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_session_repository_find_active(
        txn, (cis_bytes_view_t){digest, sizeof(digest)}, &session, out_error);
    if (status == CIS_ERR_NOT_FOUND) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    if (status != CIS_OK) goto rollback;
    status = cis_auth_repository_get_principal_for_update(
        txn, session.principal_id, session_copy_principal, &state, out_error);
    if (status == CIS_ERR_NOT_FOUND) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    if (status != CIS_OK) goto rollback;
    if (state.enabled == 0U || state.authz_version != session.authz_version ||
        !session_authn_matches_principal(session.authn_method,
                                         state.principal_type)) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    status = cis_auth_session_repository_touch(
        txn, (cis_bytes_view_t){digest, sizeof(digest)},
        service->idle_timeout_seconds, out_error);
    if (status == CIS_ERR_NOT_FOUND) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    if (status != CIS_OK) goto rollback;
    status = cis_auth_principal_create_internal(
        session.principal_id, session.authz_version, &principal, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    if (status != CIS_OK) goto cleanup;
    *out_principal = principal;
    principal = NULL;
    session_app_error(out_error, CIS_OK, "ok");
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (principal != NULL) cis_auth_principal_release(principal);
    if (txn != NULL) cis_db_txn_destroy(txn);
    OPENSSL_cleanse(raw_token, sizeof(raw_token));
    OPENSSL_cleanse(digest, sizeof(digest));
    return status;
}

/* 撤销指定令牌对应的活动会话；数据库只使用令牌摘要定位记录。 */
cis_status_t cis_auth_session_revoke(
    cis_auth_session_service_t *service, cis_str_view_t token,
    cis_auth_session_revoke_reason_t reason, cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    uint8_t raw_token[SESSION_TOKEN_BYTES] = {0};
    uint8_t digest[SESSION_HASH_BYTES] = {0};
    cis_status_t status;
    if (service == NULL || reason < CIS_AUTH_SESSION_REVOKE_LOGOUT ||
        reason > CIS_AUTH_SESSION_REVOKE_SECURITY ||
        !session_token_decode(token, raw_token))
        return session_app_denied(out_error);
    status = session_token_digest(raw_token, digest, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_session_repository_revoke(
        txn, (cis_bytes_view_t){digest, sizeof(digest)}, (uint8_t)reason,
        out_error);
    if (status == CIS_ERR_NOT_FOUND) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (txn != NULL) cis_db_txn_destroy(txn);
    OPENSSL_cleanse(raw_token, sizeof(raw_token));
    OPENSSL_cleanse(digest, sizeof(digest));
    return status;
}

/* 撤销当前主体全部活动会话；主体句柄必须仍有效且版本未发生变化。 */
cis_status_t cis_auth_session_revoke_principal(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal,
    cis_auth_session_revoke_reason_t reason,
    uint64_t *out_revoked_count, cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    session_principal_state_t state = {0U, 0U, 0U};
    uint64_t principal_id = 0U, authz_version = 0U;
    cis_status_t status;
    if (out_revoked_count != NULL) *out_revoked_count = 0U;
    if (service == NULL || principal == NULL || out_revoked_count == NULL ||
        reason < CIS_AUTH_SESSION_REVOKE_LOGOUT ||
        reason > CIS_AUTH_SESSION_REVOKE_SECURITY) {
        session_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "auth_session.invalid_revoke_principal_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_auth_principal_snapshot_internal(
        principal, &principal_id, &authz_version, out_error);
    if (status != CIS_OK) return status;
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_repository_get_principal_for_update(
        txn, principal_id, session_copy_principal, &state, out_error);
    if (status != CIS_OK) goto rollback;
    if (state.enabled == 0U || state.authz_version != authz_version) {
        status = session_app_denied(out_error);
        goto rollback;
    }
    status = cis_auth_session_repository_revoke_principal(
        txn, principal_id, (uint8_t)reason, out_revoked_count, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (txn != NULL) cis_db_txn_destroy(txn);
    return status;
}


typedef struct {
    cis_auth_session_view_t *view;
} session_view_context_t;

/* 复制主体公开展示字段；不保留 Repository 回调期间有效的数据库视图。 */
static cis_status_t session_view_principal(
    const cis_auth_principal_record_t *record, void *user_data,
    cis_error_t *error)
{
    session_view_context_t *context = (session_view_context_t *)user_data;
    cis_auth_session_view_t *view;
    if (record == NULL || context == NULL || context->view == NULL ||
        record->principal_type < 1U || record->principal_type > 3U ||
        record->enabled != 1U) {
        session_app_error(error, CIS_ERR_INVALID_STATE,
                          "auth_session.principal_not_available");
        return CIS_ERR_INVALID_STATE;
    }
    view = context->view;
    view->principal_type = record->principal_type;
    if (record->display_name.data != NULL) {
        if (record->display_name.len > sizeof(view->display_name) - 1U) {
            session_app_error(error, CIS_ERR_INTEGRITY,
                              "auth_session.display_name_too_long");
            return CIS_ERR_INTEGRITY;
        }
        memcpy(view->display_name, record->display_name.data,
               record->display_name.len);
        view->display_name[record->display_name.len] = '\0';
        view->has_display_name = 1U;
    }
    return CIS_OK;
}

/* 复制角色分配；超过 DTO 上限时拒绝截断，避免客户端误判摘要完整性。 */
static cis_status_t session_view_role(
    const cis_auth_role_assignment_record_t *record, void *user_data,
    cis_error_t *error)
{
    session_view_context_t *context = (session_view_context_t *)user_data;
    cis_auth_session_view_t *view;
    cis_auth_session_role_view_t *target;
    if (record == NULL || context == NULL || context->view == NULL) {
        session_app_error(error, CIS_ERR_INVALID_ARGUMENT,
                          "auth_session.invalid_role_view");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    view = context->view;
    if (view->role_count >= CIS_AUTH_SESSION_VIEW_ROLE_MAX ||
        record->role_code.data == NULL || record->role_name.data == NULL ||
        record->scope_object_id.data == NULL ||
        record->role_code.len > CIS_AUTH_SESSION_VIEW_ROLE_CODE_MAX ||
        record->role_name.len > CIS_AUTH_SESSION_VIEW_ROLE_NAME_MAX ||
        record->scope_object_id.len > CIS_AUTH_SESSION_VIEW_SCOPE_ID_MAX ||
        record->scope_type < 1U || record->scope_type > 3U) {
        session_app_error(error, CIS_ERR_RESOURCE_EXHAUSTED,
                          "auth_session.role_view_limit_exceeded");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    target = &view->roles[view->role_count];
    memcpy(target->code, record->role_code.data, record->role_code.len);
    target->code[record->role_code.len] = '\0';
    memcpy(target->name, record->role_name.data, record->role_name.len);
    target->name[record->role_name.len] = '\0';
    memcpy(target->scope_object_id, record->scope_object_id.data,
           record->scope_object_id.len);
    target->scope_object_id[record->scope_object_id.len] = '\0';
    target->scope_type = record->scope_type;
    view->role_count++;
    return CIS_OK;
}

/* 读取请求主体安全展示 DTO，并核对主体授权版本仍与请求句柄一致。 */
cis_status_t cis_auth_session_describe(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal,
    cis_auth_session_view_t *out_view,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {1U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    session_view_context_t context;
    uint64_t principal_id = 0U, expected_version = 0U;
    session_principal_state_t state = {0U, 0U, 0U};
    cis_status_t status;
    if (out_view != NULL) memset(out_view, 0, sizeof(*out_view));
    if (service == NULL || principal == NULL || out_view == NULL) {
        session_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "auth_session.invalid_describe_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_auth_principal_snapshot_internal(
        principal, &principal_id, &expected_version, out_error);
    if (status != CIS_OK) return status;
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) return status;
    context.view = out_view;
    status = cis_auth_repository_get_principal(
        txn, principal_id, session_view_principal, &context, out_error);
    if (status == CIS_OK)
        status = cis_auth_repository_get_principal(
            txn, principal_id, session_copy_principal, &state, out_error);
    if (status == CIS_OK && state.authz_version != expected_version) {
        session_app_error(out_error, CIS_ERR_INVALID_STATE,
                          "auth_session.authorization_changed");
        status = CIS_ERR_INVALID_STATE;
    }
    if (status == CIS_OK)
        status = cis_auth_repository_list_principal_roles(
            txn, principal_id, session_view_role, &context, out_error);
    if (status == CIS_OK) status = cis_db_txn_commit(txn, out_error);
    else (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    if (status != CIS_OK) memset(out_view, 0, sizeof(*out_view));
    else session_app_error(out_error, CIS_OK, "ok");
    return status;
}
