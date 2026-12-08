/*
 * 中文模块说明：首次管理员初始化 Repository。
 * 通过锁定内置管理员角色行串行化初始化请求，并在同一事务中创建主体、账号和全局管理员角色。
 * 本模块不读取密码明文、不生成密码哈希、不提交事务。
 */
#include "certservers/repository/auth.h"
#include "certservers/db/statement.h"

#include <stdio.h>
#include <string.h>

/* 设置首次管理员初始化的错误信息。 */
static void admin_bootstrap_error(cis_error_t *error, cis_status_t status,
                                  const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 构造无符号整数绑定值。 */
static cis_db_value_t admin_bootstrap_u64(uint64_t value)
{
    cis_db_value_t result;
    memset(&result, 0, sizeof(result));
    result.type = CIS_DB_VALUE_U64;
    result.as.u64 = value;
    return result;
}

/* 执行无参数 SQL 语句，供锁定内置管理员角色使用。 */
static cis_status_t admin_bootstrap_lock_role(
    cis_db_txn_t *txn, cis_error_t *error)
{
    static const char sql[] =
        "SELECT id FROM cis_auth_role "
        "WHERE role_code='administrator' AND is_builtin=1 AND enabled=1 FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        admin_bootstrap_error(error, CIS_ERR_INTEGRITY,
                              "admin_bootstrap.builtin_admin_role_missing");
        return CIS_ERR_INTEGRITY;
    }
    return status;
}

/* 检查是否已经存在本地管理账号或全局管理员角色分配。 */
static cis_status_t admin_bootstrap_check_empty(
    cis_db_txn_t *txn, uint8_t *out_empty, cis_error_t *error)
{
    static const char sql[] =
        "SELECT (SELECT COUNT(*) FROM cis_admin_account) + "
        "(SELECT COUNT(*) FROM cis_auth_principal_role "
        "WHERE role_id=(SELECT id FROM cis_auth_role WHERE role_code='administrator') "
        "AND scope_type=1 AND scope_object_id='' AND enabled=1)";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    uint64_t count = 0U;
    cis_status_t status;
    *out_empty = 0U;
    status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        admin_bootstrap_error(error, CIS_ERR_INTEGRITY,
                              "admin_bootstrap.admin_count_missing");
        status = CIS_ERR_INTEGRITY;
    }
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK) {
        if (value.type == CIS_DB_VALUE_U64) count = value.as.u64;
        else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
            count = (uint64_t)value.as.i64;
        else {
            admin_bootstrap_error(error, CIS_ERR_INTEGRITY,
                                  "admin_bootstrap.admin_count_invalid");
            status = CIS_ERR_INTEGRITY;
        }
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK) *out_empty = count == 0U ? 1U : 0U;
    return status;
}

/* 执行一次性管理员初始化；任何一步失败均由调用方回滚整个事务。 */
cis_status_t cis_auth_repository_bootstrap_first_admin(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *principal,
    cis_str_view_t login_name, cis_str_view_t password_hash,
    uint64_t *out_principal_id, cis_error_t *out_error)
{
    uint8_t empty = 0U;
    uint64_t role_id = 0U;
    cis_status_t status;
    if (out_principal_id != NULL) *out_principal_id = 0U;
    if (txn == NULL || principal == NULL || out_principal_id == NULL ||
        principal->type != CIS_AUTH_PRINCIPAL_LOCAL_ADMIN ||
        principal->identity_namespace.data == NULL ||
        principal->identity_namespace.len != 5U ||
        memcmp(principal->identity_namespace.data, "local", 5U) != 0 ||
        principal->external_subject_id.data == NULL ||
        principal->external_subject_id.len == 0U ||
        principal->external_subject_id.len > 255U ||
        login_name.data == NULL || login_name.len == 0U ||
        login_name.len > 128U || password_hash.data == NULL ||
        password_hash.len == 0U || password_hash.len > 512U) {
        admin_bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                              "admin_bootstrap.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (cis_db_txn_is_read_only(txn) != 0U ||
        cis_db_txn_get_isolation_level(txn) != CIS_DB_ISOLATION_READ_COMMITTED) {
        admin_bootstrap_error(out_error, CIS_ERR_INVALID_STATE,
                              "admin_bootstrap.write_read_committed_required");
        return CIS_ERR_INVALID_STATE;
    }
    status = admin_bootstrap_lock_role(txn, out_error);
    if (status != CIS_OK) return status;
    status = admin_bootstrap_check_empty(txn, &empty, out_error);
    if (status != CIS_OK) return status;
    if (empty == 0U) {
        admin_bootstrap_error(out_error, CIS_ERR_INVALID_STATE,
                              "admin_bootstrap.already_initialized");
        return CIS_ERR_INVALID_STATE;
    }
    status = cis_auth_repository_create_principal(
        txn, principal, out_principal_id, out_error);
    if (status != CIS_OK) return status;
    status = cis_auth_repository_create_admin_account(
        txn, *out_principal_id, login_name, password_hash, out_error);
    if (status != CIS_OK) return status;

    /* 内置管理员角色在数据库初始化迁移中创建；此处只读取其稳定角色 ID。 */
    {
        static const char role_sql[] =
            "SELECT id FROM cis_auth_role WHERE role_code='administrator' "
            "AND is_builtin=1 AND enabled=1";
        cis_db_stmt_t *stmt = NULL;
        cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
        cis_db_value_t value;
        status = cis_db_stmt_prepare(txn,
            (cis_str_view_t){role_sql, sizeof(role_sql) - 1U}, &stmt, out_error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
        if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
            admin_bootstrap_error(out_error, CIS_ERR_INTEGRITY,
                                  "admin_bootstrap.builtin_admin_role_missing");
            status = CIS_ERR_INTEGRITY;
        }
        if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, out_error);
        if (status == CIS_OK && value.type == CIS_DB_VALUE_U64)
            role_id = value.as.u64;
        else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 && value.as.i64 > 0)
            role_id = (uint64_t)value.as.i64;
        else if (status == CIS_OK) {
            admin_bootstrap_error(out_error, CIS_ERR_INTEGRITY,
                                  "admin_bootstrap.builtin_admin_role_id_invalid");
            status = CIS_ERR_INTEGRITY;
        }
        if (stmt != NULL) cis_db_stmt_destroy(stmt);
    }
    if (status != CIS_OK) return status;
    status = cis_auth_repository_assign_role(
        txn, *out_principal_id, role_id, 1U, (cis_str_view_t){"", 0U}, out_error);
    if (status == CIS_OK) admin_bootstrap_error(out_error, CIS_OK, "ok");
    return status;
}
