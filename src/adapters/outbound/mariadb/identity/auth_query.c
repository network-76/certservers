/*
 * 中文模块说明：身份主体只读查询 Repository。
 * 本文件只读取统一主体表；不读取或返回密码哈希、会话令牌等认证秘密。
 * 字符串列视图仅在当前行回调期间有效，回调不得保存底层指针。
 */
#include "certservers/modules/identity/ports/auth_query.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

/* 设置稳定错误码和消息键，不向上层暴露 SQL 及绑定值。 */
static void auth_query_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 绑定无符号整数参数。 */
static cis_status_t auth_query_bind_u64(cis_db_stmt_t *stmt, size_t index, uint64_t number, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 安全读取非负整数列，拒绝负数及非整数类型。 */
static cis_status_t auth_query_column_u64(cis_db_stmt_t *stmt, size_t index, uint64_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) { *out = value.as.u64; return CIS_OK; }
    if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) { *out = (uint64_t)value.as.i64; return CIS_OK; }
    auth_query_error(error, CIS_ERR_INTEGRITY, "auth_query.invalid_integer");
    return CIS_ERR_INTEGRITY;
}

/* 读取文本列；SQL NULL 使用 data=NULL、len=0 表示。 */
static cis_status_t auth_query_column_text(cis_db_stmt_t *stmt, size_t index, cis_str_view_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_NULL) { out->data = NULL; out->len = 0U; return CIS_OK; }
    if (value.type != CIS_DB_VALUE_TEXT) {
        auth_query_error(error, CIS_ERR_INTEGRITY, "auth_query.invalid_text");
        return CIS_ERR_INTEGRITY;
    }
    *out = value.as.text;
    return CIS_OK;
}

/* 将当前行解码为主体记录，并在视图仍有效时调用业务回调。 */
static cis_status_t auth_query_emit_principal(cis_db_stmt_t *stmt, cis_auth_principal_callback_t callback,
    void *user_data, uint64_t *out_id, cis_error_t *error)
{
    cis_auth_principal_record_t record;
    uint64_t principal_type = 0U, enabled = 0U;
    cis_status_t status;
    memset(&record, 0, sizeof(record));
    status = auth_query_column_u64(stmt, 0U, &record.id, error);
    if (status == CIS_OK) status = auth_query_column_u64(stmt, 1U, &principal_type, error);
    if (status == CIS_OK) status = auth_query_column_text(stmt, 2U, &record.identity_namespace, error);
    if (status == CIS_OK) status = auth_query_column_text(stmt, 3U, &record.external_subject_id, error);
    if (status == CIS_OK) status = auth_query_column_text(stmt, 4U, &record.display_name, error);
    if (status == CIS_OK) status = auth_query_column_u64(stmt, 5U, &enabled, error);
    if (status == CIS_OK) status = auth_query_column_u64(stmt, 6U, &record.authz_version, error);
    if (status != CIS_OK) return status;
    if (record.id == 0U || principal_type < 1U || principal_type > 3U || enabled > 1U ||
        record.identity_namespace.data == NULL || record.external_subject_id.data == NULL) {
        auth_query_error(error, CIS_ERR_INTEGRITY, "auth_query.invalid_principal");
        return CIS_ERR_INTEGRITY;
    }
    record.principal_type = (uint8_t)principal_type;
    record.enabled = (uint8_t)enabled;
    if (out_id != NULL) *out_id = record.id;
    return callback(&record, user_data, error);
}

cis_status_t cis_auth_repository_get_principal(cis_db_txn_t *txn, uint64_t principal_id,
    cis_auth_principal_callback_t callback, void *user_data, cis_error_t *out_error)
{
    static const char sql[] = "SELECT id,principal_type,identity_namespace,external_subject_id,display_name,enabled,authz_version FROM cis_auth_principal WHERE id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || callback == NULL) {
        auth_query_error(out_error, CIS_ERR_INVALID_ARGUMENT, "auth_query.invalid_get_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    auth_query_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 0U, principal_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        auth_query_error(out_error, CIS_ERR_NOT_FOUND, "auth_query.principal_not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK) status = auth_query_emit_principal(stmt, callback, user_data, NULL, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        auth_query_error(out_error, status, "auth_query.get_failed");
    return status;
}

cis_status_t cis_auth_repository_list_principals(cis_db_txn_t *txn, uint8_t principal_type,
    int8_t enabled_filter, uint64_t after_id, uint32_t page_size,
    cis_auth_principal_callback_t callback, void *user_data,
    uint8_t *out_has_more, uint64_t *out_next_id, cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT id,principal_type,identity_namespace,external_subject_id,display_name,enabled,authz_version "
        "FROM cis_auth_principal WHERE (?=0 OR principal_type=?) AND (?=2 OR enabled=?) "
        "AND id>? ORDER BY id ASC LIMIT ?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    uint32_t emitted = 0U;
    uint64_t last_id = 0U;
    if (out_has_more != NULL) *out_has_more = 0U;
    if (out_next_id != NULL) *out_next_id = 0U;
    if (txn == NULL || callback == NULL || out_has_more == NULL || out_next_id == NULL ||
        principal_type > 3U || enabled_filter < -1 || enabled_filter > 1 ||
        page_size == 0U || page_size > CIS_AUTH_QUERY_PAGE_MAX) {
        auth_query_error(out_error, CIS_ERR_INVALID_ARGUMENT, "auth_query.invalid_list_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    auth_query_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 0U, principal_type, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 1U, principal_type, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 2U, enabled_filter < 0 ? 2U : (uint64_t)enabled_filter, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 3U, enabled_filter < 0 ? UINT64_MAX : (uint64_t)enabled_filter, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 4U, after_id, out_error);
    if (status == CIS_OK) status = auth_query_bind_u64(stmt, 5U, (uint64_t)page_size + 1U, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    while (status == CIS_OK) {
        uint64_t row_id = 0U;
        status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        if (emitted == page_size) { *out_has_more = 1U; break; }
        status = auth_query_emit_principal(stmt, callback, user_data, &row_id, out_error);
        if (status == CIS_OK) { last_id = row_id; emitted++; }
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && emitted > 0U) *out_next_id = last_id;
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        auth_query_error(out_error, status, "auth_query.list_failed");
    return status;
}


/* 锁定主体行并读取当前状态，避免会话验证与并发禁用/授权变更穿越。 */
cis_status_t cis_auth_repository_get_principal_for_update(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_auth_principal_callback_t callback, void *user_data,
    cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT id,principal_type,identity_namespace,external_subject_id,"
        "display_name,enabled,authz_version FROM cis_auth_principal "
        "WHERE id=? FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || callback == NULL) {
        auth_query_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_query.invalid_get_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    auth_query_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK)
        status = auth_query_bind_u64(stmt, 0U, principal_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        auth_query_error(out_error, CIS_ERR_NOT_FOUND,
                         "auth_query.principal_not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = auth_query_emit_principal(stmt, callback, user_data, NULL,
                                           out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        auth_query_error(out_error, status, "auth_query.get_for_update_failed");
    return status;
}


/* 查询主体当前有效的角色分配；只返回角色公开代码、名称和授权范围。 */
cis_status_t cis_auth_repository_list_principal_roles(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_auth_role_callback_t callback, void *user_data,
    cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT r.role_code,r.role_name,pr.scope_type,pr.scope_object_id "
        "FROM cis_auth_principal_role pr "
        "JOIN cis_auth_role r ON r.id=pr.role_id "
        "WHERE pr.principal_id=? AND pr.enabled=1 AND r.enabled=1 "
        "AND (pr.valid_from IS NULL OR pr.valid_from<=UTC_TIMESTAMP(6)) "
        "AND (pr.valid_until IS NULL OR pr.valid_until>UTC_TIMESTAMP(6)) "
        "ORDER BY r.role_code,pr.scope_type,pr.scope_object_id LIMIT 33";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || callback == NULL) {
        auth_query_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_query.invalid_role_list_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    auth_query_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK)
        status = auth_query_bind_u64(stmt, 0U, principal_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    while (status == CIS_OK) {
        cis_auth_role_assignment_record_t record;
        uint64_t scope = 0U;
        memset(&record, 0, sizeof(record));
        status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        status = auth_query_column_text(stmt, 0U, &record.role_code, out_error);
        if (status == CIS_OK)
            status = auth_query_column_text(stmt, 1U, &record.role_name, out_error);
        if (status == CIS_OK)
            status = auth_query_column_u64(stmt, 2U, &scope, out_error);
        if (status == CIS_OK)
            status = auth_query_column_text(stmt, 3U, &record.scope_object_id,
                                            out_error);
        if (status != CIS_OK) break;
        if (record.role_code.data == NULL || record.role_name.data == NULL ||
            record.scope_object_id.data == NULL || scope < 1U || scope > 3U) {
            auth_query_error(out_error, CIS_ERR_INTEGRITY,
                             "auth_query.invalid_role_assignment");
            status = CIS_ERR_INTEGRITY;
            break;
        }
        record.scope_type = (uint8_t)scope;
        status = callback(&record, user_data, out_error);
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        auth_query_error(out_error, status, "auth_query.role_list_failed");
    return status;
}
