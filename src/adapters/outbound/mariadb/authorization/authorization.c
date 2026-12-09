/*
 * 中文模块说明：本文件实现统一授权模型的只读 Repository 查询。
 * 授权必须同时满足主体、账号、角色、角色权限关联、有效期和资源范围。
 * 本层不创建可信主体，不执行认证，也不缓存权限结果。
 */

#include "certservers/modules/authorization/ports/authorization.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

/* 设置 Repository 错误，避免向调用方泄漏 SQL 和数据库绑定值。 */
static void authz_error(cis_error_t *error, cis_status_t status,
                        const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 绑定无符号整数参数，统一处理零起始参数索引。 */
static cis_status_t bind_u64(cis_db_stmt_t *stmt, size_t index,
                             uint64_t number, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 绑定只读字符串视图；数据库语句层负责复制绑定数据。 */
static cis_status_t bind_text(cis_db_stmt_t *stmt, size_t index,
                              cis_str_view_t text, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = text;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 将数据库整数列安全转换为 uint64_t，拒绝负数和非整数类型。 */
static cis_status_t read_u64(cis_db_stmt_t *stmt, size_t index,
                             uint64_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) {
        *out = value.as.u64;
        return CIS_OK;
    }
    if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        *out = (uint64_t)value.as.i64;
        return CIS_OK;
    }
    authz_error(error, CIS_ERR_INTEGRITY, "authz.invalid_query_result");
    return CIS_ERR_INTEGRITY;
}

/* 校验字符串视图边界，拒绝空值、超长值和内嵌 NUL。 */
static int valid_text(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U &&
           value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/*
 * 检查主体是否拥有指定权限。
 * 管理账号额外检查账号启用和锁定状态；角色分配同时检查生效时间。
 * 全局分配可覆盖对象范围，非全局分配必须与请求范围类型及对象 ID 精确匹配。
 */
cis_status_t cis_authz_repository_check(
    cis_db_txn_t *txn,
    uint64_t principal_id,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    uint8_t *out_allowed,
    cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT EXISTS("
        "SELECT 1 FROM cis_auth_principal AS p "
        "JOIN cis_auth_principal_role AS pr ON pr.principal_id=p.id "
        "JOIN cis_auth_role AS r ON r.id=pr.role_id "
        "JOIN cis_auth_role_permission AS rp ON rp.role_id=r.id "
        "JOIN cis_auth_permission AS pm ON pm.id=rp.permission_id "
        "LEFT JOIN cis_admin_account AS aa ON aa.principal_id=p.id "
        "WHERE p.id=? AND p.enabled=1 AND p.principal_type IN (1,2,3) "
        "AND (p.principal_type<>1 OR "
        "(aa.id IS NOT NULL AND aa.account_status=1 AND "
        "(aa.locked_until IS NULL OR aa.locked_until<=UTC_TIMESTAMP(6)))) "
        "AND pr.enabled=1 "
        "AND (pr.valid_from IS NULL OR pr.valid_from<=UTC_TIMESTAMP(6)) "
        "AND (pr.valid_until IS NULL OR pr.valid_until>UTC_TIMESTAMP(6)) "
        "AND r.enabled=1 AND pm.permission_code=? AND pm.resource_type=? "
        "AND (pr.scope_type=1 OR "
        "(?<>1 AND pr.scope_type=? AND pr.scope_object_id=?))"
        ")";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_status_t status;
    uint64_t allowed = 0U;

    if (out_allowed != NULL) *out_allowed = 0U;
    if (txn == NULL || principal_id == 0U || out_allowed == NULL ||
        scope == NULL ||
        !valid_text(permission_code, 96U) ||
        !valid_text(resource_type, 64U) ||
        scope->type < CIS_AUTH_SCOPE_GLOBAL ||
        scope->type > CIS_AUTH_SCOPE_DIRECTORY_GROUP ||
        (scope->type == CIS_AUTH_SCOPE_GLOBAL &&
         (scope->object_id.data != NULL || scope->object_id.len != 0U)) ||
        (scope->type != CIS_AUTH_SCOPE_GLOBAL &&
         !valid_text(scope->object_id, 128U))) {
        authz_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                    "authz.invalid_check_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    authz_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 0U, principal_id, out_error);
    if (status == CIS_OK) status = bind_text(stmt, 1U, permission_code, out_error);
    if (status == CIS_OK) status = bind_text(stmt, 2U, resource_type, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 3U, (uint64_t)scope->type, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 4U, (uint64_t)scope->type, out_error);
    if (status == CIS_OK) {
        if (scope->type == CIS_AUTH_SCOPE_GLOBAL) {
            cis_db_value_t null_value;
            memset(&null_value, 0, sizeof(null_value));
            null_value.type = CIS_DB_VALUE_TEXT;
            null_value.as.text = (cis_str_view_t){"", 0U};
            status = cis_db_stmt_bind(stmt, 5U, &null_value, out_error);
        } else {
            status = bind_text(stmt, 5U, scope->object_id, out_error);
        }
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        authz_error(out_error, CIS_ERR_INTEGRITY, "authz.missing_query_result");
        status = CIS_ERR_INTEGRITY;
    }
    if (status == CIS_OK) status = read_u64(stmt, 0U, &allowed, out_error);
    if (status == CIS_OK && allowed > 1U) {
        authz_error(out_error, CIS_ERR_INTEGRITY, "authz.invalid_boolean_result");
        status = CIS_ERR_INTEGRITY;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK) *out_allowed = (uint8_t)allowed;
    else if (out_error != NULL && out_error->code == CIS_OK)
        authz_error(out_error, status, "authz.repository_check_failed");
    return status;
}


/*
 * 锁定当前主体并校验句柄版本。
 * 使用当前读（SELECT ... FOR UPDATE），避免事务早先建立的一致性快照掩盖已提交的撤权。
 * 主体行锁由调用方事务持有至提交/回滚；所有授权变更必须在同事务递增该主体版本。
 */
cis_status_t cis_authz_repository_lock_principal(
    cis_db_txn_t *txn,
    uint64_t principal_id,
    uint64_t expected_authz_version,
    cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT enabled,authz_version FROM cis_auth_principal "
        "WHERE id=? FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    uint64_t enabled = 0U;
    uint64_t current_version = 0U;

    if (txn == NULL || principal_id == 0U) {
        authz_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                    "authz.invalid_principal_lock_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    authz_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 0U, principal_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        authz_error(out_error, CIS_ERR_INVALID_STATE,
                    "authz.principal_missing_or_invalid");
        status = CIS_ERR_INVALID_STATE;
    }
    if (status == CIS_OK)
        status = read_u64(stmt, 0U, &enabled, out_error);
    if (status == CIS_OK)
        status = read_u64(stmt, 1U, &current_version, out_error);
    if (status == CIS_OK &&
        (enabled != 1U || current_version != expected_authz_version)) {
        authz_error(out_error, CIS_ERR_INVALID_STATE,
                    "authz.principal_handle_stale");
        status = CIS_ERR_INVALID_STATE;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        authz_error(out_error, status, "authz.principal_lock_failed");
    return status;
}
