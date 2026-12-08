/*
 * 中文模块说明：身份与权限管理 Repository 的首批写操作。
 * 所有 SQL 均为参数化单语句；本模块不提交事务、不写审计、不认证用户。
 */

#include "certservers/repository/auth.h"
#include "certservers/db/statement.h"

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

static cis_status_t auth_bind(cis_db_stmt_t *stmt, size_t index,
                              cis_db_value_type_t type, uint64_t number,
                              cis_str_view_t text, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = type;
    if (type == CIS_DB_VALUE_U64) value.as.u64 = number;
    else if (type == CIS_DB_VALUE_BOOL) value.as.boolean = (uint8_t)number;
    else if (type == CIS_DB_VALUE_TEXT) value.as.text = text;
    return cis_db_stmt_bind(stmt, index, &value, error);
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
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.admin_account_not_found");
        return CIS_ERR_NOT_FOUND;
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
        auth_repo_error(out_error, CIS_ERR_NOT_FOUND,
                        "auth_repository.role_not_found");
        return CIS_ERR_NOT_FOUND;
    }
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
    return status;
}

cis_status_t cis_auth_repository_assign_role(
    cis_db_txn_t *txn, uint64_t principal_id, uint64_t role_id,
    uint8_t scope_type, cis_str_view_t scope_object_id,
    cis_error_t *out_error)
{
    cis_db_value_t values[4];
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
    return auth_exec(txn,
        "INSERT INTO cis_auth_principal_role "
        "(principal_id,role_id,scope_type,scope_object_id,enabled) VALUES (?,?,?,?,1) "
        "ON DUPLICATE KEY UPDATE enabled=1,updated_at=UTC_TIMESTAMP(6)",
        values, 4U, NULL, NULL, out_error);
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
    return status;
}
