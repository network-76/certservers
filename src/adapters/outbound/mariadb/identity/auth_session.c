/*
 * 中文模块说明：认证会话持久化 Repository。
 * 本模块只处理数据库中的令牌摘要和会话状态，不接触明文令牌、随机数或密码学摘要。
 */

#include "certservers/modules/identity/ports/auth_session.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

/* 设置会话 Repository 的稳定错误码和消息键。 */
static void session_error(cis_error_t *error, cis_status_t status,
                          const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 验证令牌摘要固定为 32 字节且具有有效数据指针。 */
static int session_hash_valid(cis_bytes_view_t hash)
{
    return hash.data != NULL && hash.len == CIS_AUTH_SESSION_TOKEN_HASH_SIZE;
}

/* 构造无符号整数数据库绑定值。 */
static cis_db_value_t session_u64(uint64_t number)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return value;
}

/* 构造文本数据库绑定值；空视图表示 SQL NULL。 */
static cis_db_value_t session_text(cis_str_view_t text)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = text.data == NULL ? CIS_DB_VALUE_NULL : CIS_DB_VALUE_TEXT;
    if (text.data != NULL) value.as.text = text;
    return value;
}

/* 构造二进制数据库绑定值。 */
static cis_db_value_t session_bytes(cis_bytes_view_t bytes)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_BYTES;
    value.as.bytes = bytes;
    return value;
}

/* 执行 Repository 自有 SQL，并可读取受影响行数或自增主键。 */
static cis_status_t session_execute(
    cis_db_txn_t *txn, const char *sql, const cis_db_value_t *values,
    size_t value_count, uint64_t *out_id, uint64_t *out_affected,
    cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    size_t index;
    if (out_id != NULL) *out_id = 0U;
    if (out_affected != NULL) *out_affected = 0U;
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, strlen(sql)}, &stmt, error);
    for (index = 0U; status == CIS_OK && index < value_count; ++index)
        status = cis_db_stmt_bind(stmt, index, &values[index], error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK && out_id != NULL)
        status = cis_db_stmt_last_insert_id(stmt, out_id, error);
    if (status == CIS_OK && out_affected != NULL)
        status = cis_db_stmt_rows_affected(stmt, out_affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 将数据库非负整数列安全转换为 uint64_t。 */
static cis_status_t session_column_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t *out_value,
    cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) {
        *out_value = value.as.u64;
        return CIS_OK;
    }
    if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        *out_value = (uint64_t)value.as.i64;
        return CIS_OK;
    }
    session_error(error, CIS_ERR_INTEGRITY, "auth_session.invalid_integer");
    return CIS_ERR_INTEGRITY;
}

/* 创建持久化会话；令牌摘要由上层认证模块生成并传入。 */
cis_status_t cis_auth_session_repository_create(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint64_t principal_id, uint64_t authz_version, uint8_t authn_method,
    uint32_t idle_timeout_seconds, uint32_t absolute_timeout_seconds,
    cis_str_view_t client_metadata, uint64_t *out_session_id,
    cis_error_t *out_error)
{
    static const char sql[] =
        "INSERT INTO cis_auth_session "
        "(token_hash,principal_id,authz_version,authn_method,created_at,"
        "last_seen_at,idle_expires_at,absolute_expires_at,client_metadata) "
        "VALUES (?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6),"
        "TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(6)),"
        "TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(6)),?)";
    cis_db_value_t values[7];
    cis_status_t status;
    if (out_session_id != NULL) *out_session_id = 0U;
    if (txn == NULL || out_session_id == NULL || !session_hash_valid(token_hash) ||
        principal_id == 0U || authn_method < 1U || authn_method > 2U ||
        idle_timeout_seconds == 0U || absolute_timeout_seconds == 0U ||
        idle_timeout_seconds > absolute_timeout_seconds ||
        (client_metadata.data == NULL && client_metadata.len != 0U) ||
        client_metadata.len > 512U ||
        (client_metadata.data != NULL &&
         memchr(client_metadata.data, '\0', client_metadata.len) != NULL)) {
        session_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                      "auth_session.invalid_create_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = session_bytes(token_hash);
    values[1] = session_u64(principal_id);
    values[2] = session_u64(authz_version);
    values[3] = session_u64(authn_method);
    values[4] = session_u64(idle_timeout_seconds);
    values[5] = session_u64(absolute_timeout_seconds);
    values[6] = session_text(client_metadata);
    status = session_execute(txn, sql, values, 7U, out_session_id, NULL,
                             out_error);
    if (status == CIS_OK && *out_session_id == 0U) {
        session_error(out_error, CIS_ERR_INTEGRITY,
                      "auth_session.missing_insert_id");
        return CIS_ERR_INTEGRITY;
    }
    return status;
}

/* 查找仍有效的会话；过期、撤销和不存在对调用方统一表现为 NOT_FOUND。 */
cis_status_t cis_auth_session_repository_find_active(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    cis_auth_session_record_t *out_record, cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT id,principal_id,authz_version,authn_method "
        "FROM cis_auth_session WHERE token_hash=? AND revoked_at IS NULL "
        "AND idle_expires_at>UTC_TIMESTAMP(6) "
        "AND absolute_expires_at>UTC_TIMESTAMP(6)";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    uint64_t method = 0U;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || out_record == NULL || !session_hash_valid(token_hash)) {
        session_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                      "auth_session.invalid_find_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) {
        cis_db_value_t hash_value = session_bytes(token_hash);
        status = cis_db_stmt_bind(stmt, 0U, &hash_value, out_error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        session_error(out_error, CIS_ERR_NOT_FOUND, "auth_session.not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = session_column_u64(stmt, 0U, &out_record->id, out_error);
    if (status == CIS_OK)
        status = session_column_u64(stmt, 1U, &out_record->principal_id, out_error);
    if (status == CIS_OK)
        status = session_column_u64(stmt, 2U, &out_record->authz_version, out_error);
    if (status == CIS_OK)
        status = session_column_u64(stmt, 3U, &method, out_error);
    if (status == CIS_OK &&
        (out_record->id == 0U || out_record->principal_id == 0U ||
         method < 1U || method > 2U)) {
        session_error(out_error, CIS_ERR_INTEGRITY,
                      "auth_session.invalid_record");
        status = CIS_ERR_INTEGRITY;
    }
    if (status == CIS_OK) out_record->authn_method = (uint8_t)method;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 更新会话活动时间；空闲截止时间受绝对截止时间上限约束。 */
cis_status_t cis_auth_session_repository_touch(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint32_t idle_timeout_seconds, cis_error_t *out_error)
{
    static const char sql[] =
        "UPDATE cis_auth_session SET last_seen_at=UTC_TIMESTAMP(6),"
        "idle_expires_at=LEAST(TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(6)),"
        "absolute_expires_at) WHERE token_hash=? AND revoked_at IS NULL "
        "AND idle_expires_at>UTC_TIMESTAMP(6) "
        "AND absolute_expires_at>UTC_TIMESTAMP(6)";
    cis_db_value_t values[2];
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || !session_hash_valid(token_hash) ||
        idle_timeout_seconds == 0U) {
        session_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                      "auth_session.invalid_touch_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = session_u64(idle_timeout_seconds);
    values[1] = session_bytes(token_hash);
    status = session_execute(txn, sql, values, 2U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        session_error(out_error, CIS_ERR_NOT_FOUND, "auth_session.not_found");
        return CIS_ERR_NOT_FOUND;
    }
    return status;
}

/* 撤销指定会话，并保留撤销时间和原因供审计查询使用。 */
cis_status_t cis_auth_session_repository_revoke(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint8_t revoke_reason, cis_error_t *out_error)
{
    static const char sql[] =
        "UPDATE cis_auth_session SET revoked_at=UTC_TIMESTAMP(6),"
        "revoke_reason=? WHERE token_hash=? AND revoked_at IS NULL";
    cis_db_value_t values[2];
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || !session_hash_valid(token_hash) || revoke_reason == 0U) {
        session_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                      "auth_session.invalid_revoke_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = session_u64(revoke_reason);
    values[1] = session_bytes(token_hash);
    status = session_execute(txn, sql, values, 2U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        session_error(out_error, CIS_ERR_NOT_FOUND, "auth_session.not_found");
        return CIS_ERR_NOT_FOUND;
    }
    return status;
}

/* 撤销主体的全部活动会话，供账号禁用、密码重置和管理员操作复用。 */
cis_status_t cis_auth_session_repository_revoke_principal(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t revoke_reason,
    uint64_t *out_revoked_count, cis_error_t *out_error)
{
    static const char sql[] =
        "UPDATE cis_auth_session SET revoked_at=UTC_TIMESTAMP(6),"
        "revoke_reason=? WHERE principal_id=? AND revoked_at IS NULL";
    cis_db_value_t values[2];
    if (out_revoked_count != NULL) *out_revoked_count = 0U;
    if (txn == NULL || principal_id == 0U || revoke_reason == 0U ||
        out_revoked_count == NULL) {
        session_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                      "auth_session.invalid_revoke_principal_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = session_u64(revoke_reason);
    values[1] = session_u64(principal_id);
    return session_execute(txn, sql, values, 2U, NULL, out_revoked_count,
                           out_error);
}
