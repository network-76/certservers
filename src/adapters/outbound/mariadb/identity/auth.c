/*
 * 中文模块说明：身份与权限管理 Repository 的首批写操作。
 * 所有 SQL 均为参数化单语句；本模块不提交事务、不写审计、不认证用户。
 */

#include "certservers/modules/identity/ports/auth.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

static void auth_repo_error(cis_error_t *error, cis_status_t status,
                            const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static int auth_text_valid(cis_str_view_t value, size_t maximum,
                           int allow_empty)
{
    if (value.data == NULL) return allow_empty && value.len == 0U;
    if (value.len > maximum || (!allow_empty && value.len == 0U)) return 0;
    return memchr(value.data, '\0', value.len) == NULL;
}

static cis_status_t auth_exec(cis_db_txn_t *txn, const char *sql,
                              const cis_db_value_t *values, size_t count,
                              uint64_t *out_id, uint64_t *out_affected,
                              cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    size_t i;
    cis_str_view_t query = {sql, strlen(sql)};
    if (out_id != NULL) *out_id = 0U;
    if (out_affected != NULL) *out_affected = 0U;
    status = cis_db_stmt_prepare(txn, query, &stmt, error);
    for (i = 0U; status == CIS_OK && i < count; ++i)
        status = cis_db_stmt_bind(stmt, i, &values[i], error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK && out_id != NULL)
        status = cis_db_stmt_last_insert_id(stmt, out_id, error);
    if (status == CIS_OK && out_affected != NULL)
        status = cis_db_stmt_rows_affected(stmt, out_affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

static cis_db_value_t auth_u64(uint64_t value)
{
    cis_db_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = CIS_DB_VALUE_U64;
    v.as.u64 = value;
    return v;
}

static cis_db_value_t auth_bool(uint8_t value)
{
    cis_db_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = CIS_DB_VALUE_BOOL;
    v.as.boolean = value;
    return v;
}

static cis_db_value_t auth_text(cis_str_view_t value)
{
    cis_db_value_t v;
    memset(&v, 0, sizeof(v));
    v.type = CIS_DB_VALUE_TEXT;
    v.as.text = value;
    return v;
}


/* 读取 Repository 自有 EXISTS/COUNT 查询的单个无符号整数结果。 */
static cis_status_t auth_query_u64(cis_db_txn_t *txn, const char *sql,
                                   const cis_db_value_t *values, size_t count,
                                   uint64_t *out_value, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t column;
    cis_status_t status;
    size_t i;
    if (out_value != NULL) *out_value = 0U;
    if (txn == NULL || out_value == NULL) return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, strlen(sql)}, &stmt, error);
    for (i = 0U; status == CIS_OK && i < count; ++i)
        status = cis_db_stmt_bind(stmt, i, &values[i], error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        status = CIS_ERR_INTEGRITY;
        auth_repo_error(error, status, "auth_repository.query_row_missing");
    }
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &column, error);
    if (status == CIS_OK) {
        if (column.type == CIS_DB_VALUE_U64) *out_value = column.as.u64;
        else if (column.type == CIS_DB_VALUE_I64 && column.as.i64 >= 0)
            *out_value = (uint64_t)column.as.i64;
        else {
            status = CIS_ERR_INTEGRITY;
            auth_repo_error(error, status, "auth_repository.query_value_invalid");
        }
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/*
 * 最后一个全局管理员保护：先锁定内置管理员角色记录，再检查目标是否为
 * 有效全局管理员，并统计其他有效全局管理员。锁在调用方事务结束前持续持有，
 * 因此并发撤销操作会串行执行，不能同时通过“还存在其他管理员”的检查。
 */
static cis_status_t auth_guard_last_global_admin(
    cis_db_txn_t *txn, uint64_t principal_id, cis_error_t *error)
{
    static const char lock_sql[] =
        "SELECT id FROM cis_auth_role WHERE role_code='administrator' FOR UPDATE";
    static const char target_sql[] =
        "SELECT EXISTS(SELECT 1 FROM cis_auth_principal p "
        "LEFT JOIN cis_admin_account aa ON aa.principal_id=p.id "
        "JOIN cis_auth_principal_role pr ON pr.principal_id=p.id "
        "JOIN cis_auth_role r ON r.id=pr.role_id "
        "WHERE p.id=? AND p.principal_type IN (1,2) AND p.enabled=1 "
        "AND (p.principal_type<>1 OR (aa.id IS NOT NULL AND aa.account_status=1 "
        "AND (aa.locked_until IS NULL OR aa.locked_until<=UTC_TIMESTAMP(6)))) "
        "AND r.role_code='administrator' AND r.enabled=1 "
        "AND pr.scope_type=1 AND pr.scope_object_id='' AND pr.enabled=1 "
        "AND (pr.valid_from IS NULL OR pr.valid_from<=UTC_TIMESTAMP(6)) "
        "AND (pr.valid_until IS NULL OR pr.valid_until>UTC_TIMESTAMP(6)))";
    static const char count_sql[] =
        "SELECT COUNT(*) FROM cis_auth_principal p "
        "LEFT JOIN cis_admin_account aa ON aa.principal_id=p.id "
        "JOIN cis_auth_principal_role pr ON pr.principal_id=p.id "
        "JOIN cis_auth_role r ON r.id=pr.role_id "
        "WHERE p.id<>? AND p.principal_type IN (1,2) AND p.enabled=1 "
        "AND (p.principal_type<>1 OR (aa.id IS NOT NULL AND aa.account_status=1 "
        "AND (aa.locked_until IS NULL OR aa.locked_until<=UTC_TIMESTAMP(6)))) "
        "AND r.role_code='administrator' AND r.enabled=1 "
        "AND pr.scope_type=1 AND pr.scope_object_id='' AND pr.enabled=1 "
        "AND (pr.valid_from IS NULL OR pr.valid_from<=UTC_TIMESTAMP(6)) "
        "AND (pr.valid_until IS NULL OR pr.valid_until>UTC_TIMESTAMP(6))";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    uint64_t target_is_admin = 0U;
    uint64_t remaining = 0U;
    cis_status_t status;
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){lock_sql, sizeof(lock_sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) return status;
    if (fetched != CIS_DB_FETCH_ROW) {
        auth_repo_error(error, CIS_ERR_INTEGRITY,
                        "auth_repository.administrator_role_missing");
        return CIS_ERR_INTEGRITY;
    }
    status = auth_query_u64(txn, target_sql,
        (cis_db_value_t[]){auth_u64(principal_id)}, 1U,
        &target_is_admin, error);
    if (status != CIS_OK || target_is_admin == 0U) return status;
    status = auth_query_u64(txn, count_sql,
        (cis_db_value_t[]){auth_u64(principal_id)}, 1U, &remaining, error);
    if (status != CIS_OK) return status;
    if (remaining == 0U) {
        auth_repo_error(error, CIS_ERR_INVALID_STATE,
                        "auth_repository.last_global_admin");
        return CIS_ERR_INVALID_STATE;
    }
    return CIS_OK;
}

/* 内置管理员角色不允许停用，避免全局管理能力被一次配置操作整体关闭。 */
static cis_status_t auth_is_builtin_admin_role(
    cis_db_txn_t *txn, uint64_t role_id, uint8_t *out_is_admin,
    cis_error_t *error)
{
    uint64_t exists = 0U;
    cis_status_t status;
    *out_is_admin = 0U;
    status = auth_query_u64(txn,
        "SELECT EXISTS(SELECT 1 FROM cis_auth_role "
        "WHERE id=? AND role_code='administrator' AND is_builtin=1)",
        (cis_db_value_t[]){auth_u64(role_id)}, 1U, &exists, error);
    if (status == CIS_OK) *out_is_admin = exists != 0U ? 1U : 0U;
    return status;
}

/* 主体授权版本递增；用于账号、角色分配等变更使既有主体句柄失效。 */
static cis_status_t auth_bump_principal_version(cis_db_txn_t *txn,
                                                uint64_t principal_id,
                                                cis_error_t *error)
{
    uint64_t affected = 0U;
    cis_status_t status = auth_exec(txn,
        "UPDATE cis_auth_principal SET authz_version=authz_version+1,"
        "updated_at=UTC_TIMESTAMP(6) WHERE id=?",
        (cis_db_value_t[]){auth_u64(principal_id)}, 1U,
        NULL, &affected, error);
    if (status == CIS_OK && affected == 0U) {
        auth_repo_error(error, CIS_ERR_NOT_FOUND, "auth_repository.principal_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    return status;
}

/* 角色状态或权限点发生变化时，递增所有关联主体的授权版本。 */
static cis_status_t auth_bump_role_principals(cis_db_txn_t *txn,
                                              uint64_t role_id,
                                              cis_error_t *error)
{
    return auth_exec(txn,
        "UPDATE cis_auth_principal p "
        "JOIN cis_auth_principal_role pr ON pr.principal_id=p.id "
        "SET p.authz_version=p.authz_version+1,p.updated_at=UTC_TIMESTAMP(6) "
        "WHERE pr.role_id=?",
        (cis_db_value_t[]){auth_u64(role_id)}, 1U, NULL, NULL, error);
}

cis_status_t cis_auth_repository_create_principal(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *input,
    uint64_t *out_principal_id, cis_error_t *out_error)
{
    cis_db_value_t values[4];
    cis_status_t status;
    if (out_principal_id != NULL) *out_principal_id = 0U;
    if (txn == NULL || input == NULL || out_principal_id == NULL ||
        input->type < CIS_AUTH_PRINCIPAL_LOCAL_ADMIN ||
        input->type > CIS_AUTH_PRINCIPAL_INTERNAL_SERVICE ||
        !auth_text_valid(input->identity_namespace, 128U, 0) ||
        !auth_text_valid(input->external_subject_id, 255U, 0) ||
        !auth_text_valid(input->display_name, 128U, 1) ||
        (input->type == CIS_AUTH_PRINCIPAL_LOCAL_ADMIN &&
         (input->identity_namespace.len != 5U ||
          memcmp(input->identity_namespace.data, "local", 5U) != 0)) ||
        (input->type == CIS_AUTH_PRINCIPAL_INTERNAL_SERVICE &&
         (input->identity_namespace.len != 7U ||
          memcmp(input->identity_namespace.data, "service", 7U) != 0))) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_principal");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = auth_u64((uint64_t)input->type);
    values[1] = auth_text(input->identity_namespace);
    values[2] = auth_text(input->external_subject_id);
    memset(&values[3], 0, sizeof(values[3]));
    if (input->display_name.data == NULL) values[3].type = CIS_DB_VALUE_NULL;
    else values[3] = auth_text(input->display_name);
    status = auth_exec(txn,
        "INSERT INTO cis_auth_principal "
        "(principal_type,identity_namespace,external_subject_id,display_name,enabled) "
        "VALUES (?,?,?,?,1)", values, 4U, out_principal_id, NULL, out_error);
    return status;
}

/* 目录身份已由外部 LDAP 凭据验证后，按来源与稳定 ID 原子取得主体。 */
cis_status_t cis_auth_repository_get_or_create_directory_principal(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *input,
    uint64_t *out_principal_id, cis_error_t *out_error)
{
    cis_db_value_t values[4];
    cis_status_t status;
    if (out_principal_id != NULL) *out_principal_id = 0U;
    if (txn == NULL || input == NULL || out_principal_id == NULL ||
        input->type != CIS_AUTH_PRINCIPAL_DIRECTORY_USER ||
        !auth_text_valid(input->identity_namespace, 128U, 0) ||
        !auth_text_valid(input->external_subject_id, 255U, 0) ||
        !auth_text_valid(input->display_name, 128U, 1)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_directory_principal");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = auth_u64((uint64_t)input->type);
    values[1] = auth_text(input->identity_namespace);
    values[2] = auth_text(input->external_subject_id);
    memset(&values[3], 0, sizeof(values[3]));
    if (input->display_name.data == NULL) values[3].type = CIS_DB_VALUE_NULL;
    else values[3] = auth_text(input->display_name);
    status = auth_exec(txn,
        "INSERT INTO cis_auth_principal "
        "(principal_type,identity_namespace,external_subject_id,display_name,enabled) "
        "VALUES (?,?,?,?,1) ON DUPLICATE KEY UPDATE "
        "id=LAST_INSERT_ID(id),display_name=VALUES(display_name)",
        values, 4U, out_principal_id, NULL, out_error);
    return status;
}

cis_status_t cis_auth_repository_set_principal_enabled(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t enabled,
    cis_error_t *out_error)
{
    cis_db_value_t values[2] = {auth_bool(enabled), auth_u64(principal_id)};
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || enabled > 1U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_principal_state");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (enabled == 0U) {
        status = auth_guard_last_global_admin(txn, principal_id, out_error);
        if (status != CIS_OK) return status;
    }
    status = auth_exec(txn,
        "UPDATE cis_auth_principal SET enabled=?,authz_version=authz_version+1,"
        "updated_at=UTC_TIMESTAMP(6) WHERE id=?",
        values, 2U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.principal_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    return status;
}

cis_status_t cis_auth_repository_create_admin_account(
    cis_db_txn_t *txn, uint64_t principal_id, cis_str_view_t login_name,
    cis_str_view_t password_hash, cis_error_t *out_error)
{
    cis_db_value_t values[4] = {
        auth_u64(principal_id), auth_text(login_name), auth_text(password_hash),
        auth_u64(principal_id)
    };
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U ||
        !auth_text_valid(login_name, 128U, 0) ||
        !auth_text_valid(password_hash, 512U, 0)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_admin_account");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = auth_exec(txn,
        "INSERT INTO cis_admin_account "
        "(principal_id,login_name,password_hash,account_status) "
        "SELECT ?,?,?,1 FROM cis_auth_principal WHERE id=? AND principal_type=1",
        values, 4U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_STATE,
                        "auth_repository.local_principal_required");
        return CIS_ERR_INVALID_STATE;
    }
    if (status == CIS_OK)
        status = auth_bump_principal_version(txn, principal_id, out_error);
    return status;
}

cis_status_t cis_auth_repository_set_admin_account_status(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t account_status,
    cis_error_t *out_error)
{
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U ||
        account_status < 1U || account_status > 3U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_account_status");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (account_status != 1U) {
        status = auth_guard_last_global_admin(txn, principal_id, out_error);
        if (status != CIS_OK) return status;
    }
    status = auth_exec(txn,
        "UPDATE cis_admin_account SET account_status=?,"
        "locked_until=CASE WHEN ?=3 THEN locked_until ELSE NULL END,"
        "updated_at=UTC_TIMESTAMP(6) WHERE principal_id=?",
        (cis_db_value_t[]){auth_u64(account_status),auth_u64(account_status),
                           auth_u64(principal_id)},
        3U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        uint64_t exists = 0U;
        status = auth_query_u64(txn,
            "SELECT EXISTS(SELECT 1 FROM cis_admin_account WHERE principal_id=?)",
            (cis_db_value_t[]){auth_u64(principal_id)}, 1U, &exists, out_error);
        if (status == CIS_OK && exists == 0U) {
            auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                            "auth_repository.admin_account_not_found");
            return CIS_ERR_NOT_FOUND;
        }
    }
    if (status == CIS_OK && affected > 0U)
        status = auth_bump_principal_version(txn, principal_id, out_error);
    return status;
}

/* 创建自定义角色；只允许稳定的小写代码，避免权限标识歧义。 */
cis_status_t cis_auth_repository_create_role(
    cis_db_txn_t *txn, cis_str_view_t role_code, cis_str_view_t role_name,
    cis_str_view_t description, uint64_t *out_role_id,
    cis_error_t *out_error)
{
    size_t i;
    if (out_role_id != NULL) *out_role_id = 0U;
    if (txn == NULL || out_role_id == NULL ||
        !auth_text_valid(role_code, 64U, 0) ||
        !auth_text_valid(role_name, 128U, 0) ||
        !auth_text_valid(description, 512U, 1)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; i < role_code.len; ++i) {
        unsigned char ch = (unsigned char)role_code.data[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '.' || ch == '_' || ch == '-')) {
            auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                            "auth_repository.invalid_role_code");
            return CIS_ERR_INVALID_ARGUMENT;
        }
    }
    {
        cis_db_value_t values[3];
        values[0] = auth_text(role_code);
        values[1] = auth_text(role_name);
        if (description.data == NULL) {
            memset(&values[2], 0, sizeof(values[2]));
            values[2].type = CIS_DB_VALUE_NULL;
        } else values[2] = auth_text(description);
        return auth_exec(txn,
            "INSERT INTO cis_auth_role (role_code,role_name,description,is_builtin,enabled) "
            "VALUES (?,?,?,0,1)", values, 3U, out_role_id, NULL, out_error);
    }
}

/* 更新自定义角色展示信息；角色代码和内置角色保持不可变。 */
cis_status_t cis_auth_repository_update_role(
    cis_db_txn_t *txn, uint64_t role_id, cis_str_view_t role_name,
    cis_str_view_t description, cis_error_t *out_error)
{
    uint64_t affected = 0U, builtin = 0U, exists = 0U;
    cis_status_t status;
    if (txn == NULL || role_id == 0U ||
        !auth_text_valid(role_name, 128U, 0) ||
        !auth_text_valid(description, 512U, 1)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role_update");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = auth_query_u64(txn,
        "SELECT COALESCE(MAX(is_builtin),0) FROM cis_auth_role WHERE id=?",
        (cis_db_value_t[]){auth_u64(role_id)}, 1U, &builtin, out_error);
    if (status != CIS_OK) return status;
    status = auth_query_u64(txn,
        "SELECT EXISTS(SELECT 1 FROM cis_auth_role WHERE id=?)",
        (cis_db_value_t[]){auth_u64(role_id)}, 1U, &exists, out_error);
    if (status != CIS_OK) return status;
    if (exists == 0U) {
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.role_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    if (builtin != 0U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_STATE,
                        "auth_repository.builtin_role_immutable");
        return CIS_ERR_INVALID_STATE;
    }
    {
        cis_db_value_t values[3];
        values[0] = auth_text(role_name);
        if (description.data == NULL) {
            memset(&values[1], 0, sizeof(values[1]));
            values[1].type = CIS_DB_VALUE_NULL;
        } else values[1] = auth_text(description);
        values[2] = auth_u64(role_id);
        status = auth_exec(txn,
            "UPDATE cis_auth_role SET role_name=?,description=?,"
            "updated_at=UTC_TIMESTAMP(6) WHERE id=? AND is_builtin=0",
            values, 3U, NULL, &affected, out_error);
    }
    return status;
}

cis_status_t cis_auth_repository_set_role_enabled(
    cis_db_txn_t *txn, uint64_t role_id, uint8_t enabled,
    cis_error_t *out_error)
{
    uint64_t affected = 0U;
    uint8_t is_admin_role = 0U;
    cis_status_t status;
    cis_db_value_t values[2] = {auth_bool(enabled),auth_u64(role_id)};
    if (txn == NULL || role_id == 0U || enabled > 1U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role_state");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (enabled == 0U) {
        status = auth_is_builtin_admin_role(txn, role_id, &is_admin_role, out_error);
        if (status != CIS_OK) return status;
        if (is_admin_role != 0U) {
            auth_repo_error(out_error, CIS_ERR_INVALID_STATE,
                            "auth_repository.builtin_admin_role_cannot_disable");
            return CIS_ERR_INVALID_STATE;
        }
    }
    status = auth_exec(txn,
        "UPDATE cis_auth_role SET enabled=?,updated_at=UTC_TIMESTAMP(6) WHERE id=?",
        values, 2U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        uint64_t exists = 0U;
        status = auth_query_u64(txn,
            "SELECT EXISTS(SELECT 1 FROM cis_auth_role WHERE id=?)",
            (cis_db_value_t[]){auth_u64(role_id)}, 1U, &exists, out_error);
        if (status == CIS_OK && exists == 0U) {
            auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                            "auth_repository.role_not_found");
            return CIS_ERR_NOT_FOUND;
        }
    }
    if (status == CIS_OK && affected > 0U)
        status = auth_bump_role_principals(txn, role_id, out_error);
    return status;
}

cis_status_t cis_auth_repository_set_role_permission(
    cis_db_txn_t *txn, uint64_t role_id, uint64_t permission_id,
    uint8_t enabled, cis_error_t *out_error)
{
    const char *sql;
    uint64_t affected = 0U;
    cis_db_value_t values[2] = {auth_u64(role_id),auth_u64(permission_id)};
    cis_status_t status;
    if (txn == NULL || role_id == 0U || permission_id == 0U || enabled > 1U) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role_permission");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    sql = enabled
        ? "INSERT INTO cis_auth_role_permission (role_id,permission_id) VALUES (?,?) "
          "ON DUPLICATE KEY UPDATE role_id=VALUES(role_id)"
        : "DELETE FROM cis_auth_role_permission WHERE role_id=? AND permission_id=?";
    status = auth_exec(txn, sql, values, 2U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U && enabled == 0U) {
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.role_permission_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK && affected > 0U)
        status = auth_bump_role_principals(txn, role_id, out_error);
    return status;
}

cis_status_t cis_auth_repository_assign_role(
    cis_db_txn_t *txn, uint64_t principal_id, uint64_t role_id,
    uint8_t scope_type, cis_str_view_t scope_object_id,
    cis_error_t *out_error)
{
    cis_db_value_t values[4];
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || role_id == 0U ||
        scope_type < 1U || scope_type > 3U ||
        !auth_text_valid(scope_object_id, 128U, scope_type == 1U) ||
        (scope_type == 1U && scope_object_id.len != 0U) ||
        (scope_type != 1U && scope_object_id.len == 0U)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role_assignment");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = auth_u64(principal_id);
    values[1] = auth_u64(role_id);
    values[2] = auth_u64(scope_type);
    values[3] = auth_text(scope_object_id);
    status = auth_exec(txn,
        "INSERT INTO cis_auth_principal_role "
        "(principal_id,role_id,scope_type,scope_object_id,enabled) VALUES (?,?,?,?,1) "
        "ON DUPLICATE KEY UPDATE enabled=1,updated_at=UTC_TIMESTAMP(6)",
        values, 4U, NULL, &affected, out_error);
    if (status == CIS_OK && affected > 0U)
        status = auth_bump_principal_version(txn, principal_id, out_error);
    return status;
}

cis_status_t cis_auth_repository_revoke_role(
    cis_db_txn_t *txn, uint64_t principal_id, uint64_t role_id,
    uint8_t scope_type, cis_str_view_t scope_object_id,
    cis_error_t *out_error)
{
    cis_db_value_t values[4];
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U || role_id == 0U ||
        scope_type < 1U || scope_type > 3U ||
        !auth_text_valid(scope_object_id, 128U, scope_type == 1U) ||
        (scope_type == 1U && scope_object_id.len != 0U) ||
        (scope_type != 1U && scope_object_id.len == 0U)) {
        auth_repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_repository.invalid_role_assignment");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = auth_u64(principal_id);
    values[1] = auth_u64(role_id);
    values[2] = auth_u64(scope_type);
    values[3] = auth_text(scope_object_id);
    if (scope_type == 1U) {
        status = auth_guard_last_global_admin(txn, principal_id, out_error);
        if (status != CIS_OK) return status;
    }
    status = auth_exec(txn,
        "UPDATE cis_auth_principal_role SET enabled=0,"
        "updated_at=UTC_TIMESTAMP(6) WHERE principal_id=? AND role_id=? "
        "AND scope_type=? AND scope_object_id=? AND enabled=1",
        values, 4U, NULL, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.role_assignment_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = auth_bump_principal_version(txn, principal_id, out_error);
    return status;
}
