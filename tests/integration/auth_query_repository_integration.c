/*
 * 集成测试目的：验证身份主体详情查询、过滤和基于 ID 的稳定分页。
 * 所有测试主体在事务回滚时清理；回调只在执行期间读取字符串视图。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/db/db.h"
#include "certservers/repository/auth.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth_query.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t count;
    uint64_t last_id;
    uint64_t authz_version;
    int invalid;
} principal_query_test_state_t;

/* 验证查询结果字段，并记录当前页最后一个主体 ID。 */
static cis_status_t principal_query_test_callback(
    const cis_auth_principal_record_t *record, void *user_data,
    cis_error_t *error)
{
    principal_query_test_state_t *state = (principal_query_test_state_t *)user_data;
    (void)error;
    if (record == NULL || record->id == 0U || record->principal_type != 1U ||
        record->identity_namespace.data == NULL ||
        record->external_subject_id.data == NULL ||
        record->enabled != 1U)
        state->invalid = 1;
    state->count++;
    state->last_id = record->id;
    state->authz_version = record->authz_version;
    return CIS_OK;
}

typedef struct {
    uint32_t count;
    int invalid;
} role_query_test_state_t;

/* 验证角色列表只返回当前有效角色及范围信息。 */
static cis_status_t role_query_test_callback(
    const cis_auth_role_assignment_record_t *record, void *user_data,
    cis_error_t *error)
{
    role_query_test_state_t *state = (role_query_test_state_t *)user_data;
    (void)error;
    if (record == NULL || record->role_code.data == NULL ||
        record->role_name.data == NULL || record->scope_type != 2U ||
        record->scope_object_id.len != 18U ||
        memcmp(record->scope_object_id.data, "query-test-network", 18U) != 0)
        state->invalid = 1;
    state->count++;
    return CIS_OK;
}

/* 创建只用于本测试的主体；事务回滚会清除记录。 */
static cis_status_t create_test_principal(cis_db_txn_t *txn, const char *external_id,
    uint64_t *out_id, cis_error_t *error)
{
    cis_auth_principal_input_t input = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN,
        {"local", 5U},
        {external_id, strlen(external_id)},
        {"Query Test", 10U}
    };
    return cis_auth_repository_create_principal(txn, &input, out_id, error);
}

/* 读取内置操作员角色 ID，供授权版本失效测试使用。 */
static cis_status_t query_operator_role_id(cis_db_txn_t *txn, uint64_t *out_id,
                                           cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    const char *sql = "SELECT id FROM cis_auth_role WHERE role_code='operator'";
    cis_status_t status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, strlen(sql)}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64) *out_id = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        *out_id = (uint64_t)value.as.i64;
    else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 读取指定权限点 ID，供角色权限版本失效测试使用。 */
static cis_status_t query_permission_id(cis_db_txn_t *txn, uint64_t *out_id,
                                         cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    const char *sql = "SELECT id FROM cis_auth_permission WHERE permission_code='certificate.issue'";
    cis_status_t status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, strlen(sql)}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64) *out_id = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        *out_id = (uint64_t)value.as.i64;
    else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_txn_options_t options = {0U};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    uint64_t first_id = 0U, second_id = 0U, next_id = 0U, role_id = 0U, permission_id = 0U;
    uint64_t initial_version = 0U;
    uint8_t has_more = 0U;
    principal_query_test_state_t state = {0U, 0U, 0U, 0};
    role_query_test_state_t role_state = {0U, 0};
    cis_status_t status;
    int result = 1;

    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("auth query integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = (cis_str_view_t){socket_path, strlen(socket_path)};
    config.database = (cis_str_view_t){database, strlen(database)};
    config.username = (cis_str_view_t){username, strlen(username)};
    config.password = (cis_str_view_t){password, strlen(password)};
    config.pool_min = 1U; config.pool_max = 1U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        fprintf(stderr, "open failed: %s\n", error.message_key);
        return 1;
    }
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fprintf(stderr, "begin failed: %s\n", error.message_key);
        goto cleanup;
    }
    status = create_test_principal(txn, "auth-query-test-first", &first_id, &error);
    if (status == CIS_OK)
        status = create_test_principal(txn, "auth-query-test-second", &second_id, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "create fixture failed: %s\n", error.message_key);
        goto cleanup;
    }
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.count != 1U || state.invalid || state.last_id != first_id) {
        fprintf(stderr, "get principal failed: status=%d key=%s\n",
            (int)status, error.message_key);
        goto cleanup;
    }
    initial_version = state.authz_version;
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal_for_update(
        txn, first_id, principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.count != 1U || state.invalid ||
        state.last_id != first_id || state.authz_version != initial_version) {
        fprintf(stderr, "get principal for update failed: status=%d key=%s\\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    if (query_operator_role_id(txn, &role_id, &error) != CIS_OK ||
        cis_auth_repository_assign_role(txn, first_id, role_id, 2U,
            (cis_str_view_t){"query-test-network", 18U}, &error) != CIS_OK) {
        fprintf(stderr, "assign role for version test failed: %s\n", error.message_key);
        goto cleanup;
    }
    status = cis_auth_repository_list_principal_roles(
        txn, first_id, role_query_test_callback, &role_state, &error);
    if (status != CIS_OK || role_state.count != 1U || role_state.invalid) {
        fprintf(stderr, "list principal roles failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.authz_version <= initial_version) {
        fprintf(stderr, "role assignment did not advance authz_version\n");
        goto cleanup;
    }
    initial_version = state.authz_version;
    if (cis_auth_repository_set_role_enabled(txn, role_id, 0U, &error) != CIS_OK) {
        fprintf(stderr, "disable role for version test failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.authz_version <= initial_version) {
        fprintf(stderr, "role status change did not advance authz_version\n");
        goto cleanup;
    }
    if (cis_auth_repository_set_role_enabled(txn, role_id, 1U, &error) != CIS_OK) {
        fprintf(stderr, "restore role after version test failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK) goto cleanup;
    initial_version = state.authz_version;
    if (query_permission_id(txn, &permission_id, &error) != CIS_OK ||
        cis_auth_repository_set_role_permission(txn, role_id, permission_id, 0U, &error) != CIS_OK) {
        fprintf(stderr, "remove role permission failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.authz_version <= initial_version) {
        fprintf(stderr, "role permission change did not advance authz_version\n");
        goto cleanup;
    }
    initial_version = state.authz_version;
    if (cis_auth_repository_set_role_permission(txn, role_id, permission_id, 1U, &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(txn, first_id,
            (cis_str_view_t){"auth-query-version-test", 23U},
            (cis_str_view_t){"$test-only-placeholder", 22U}, &error) != CIS_OK) {
        fprintf(stderr, "create admin account fixture failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.authz_version <= initial_version) {
        fprintf(stderr, "admin account creation did not advance authz_version\n");
        goto cleanup;
    }
    initial_version = state.authz_version;
    if (cis_auth_repository_set_admin_account_status(txn, first_id, 2U, &error) != CIS_OK) {
        fprintf(stderr, "disable admin account failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_get_principal(txn, first_id,
        principal_query_test_callback, &state, &error);
    if (status != CIS_OK || state.authz_version <= initial_version) {
        fprintf(stderr, "account status change did not advance authz_version\n");
        goto cleanup;
    }
    if (cis_auth_repository_set_admin_account_status(txn, first_id, 1U, &error) != CIS_OK) {
        fprintf(stderr, "restore admin account after version test failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&state, 0, sizeof(state));
    status = cis_auth_repository_list_principals(txn, 1U, 1, 0U, 1U,
        principal_query_test_callback, &state, &has_more, &next_id, &error);
    if (status != CIS_OK || state.count != 1U || state.invalid ||
        has_more != 1U || next_id != state.last_id) {
        fprintf(stderr, "first page failed: status=%d key=%s count=%u more=%u\n",
            (int)status, error.message_key, state.count, (unsigned int)has_more);
        goto cleanup;
    }
    {
        uint64_t first_page_id = next_id;
        memset(&state, 0, sizeof(state));
        status = cis_auth_repository_list_principals(txn, 1U, 1, first_page_id, 1U,
            principal_query_test_callback, &state, &has_more, &next_id, &error);
        if (status != CIS_OK || state.count != 1U || state.invalid ||
            has_more != 0U || state.last_id <= first_page_id || next_id != state.last_id) {
            fprintf(stderr, "second page failed: status=%d key=%s count=%u more=%u\n",
                (int)status, error.message_key, state.count, (unsigned int)has_more);
            goto cleanup;
        }
    }
    status = cis_auth_repository_get_principal(txn, UINT64_MAX,
        principal_query_test_callback, &state, &error);
    if (status != CIS_ERR_NOT_FOUND) {
        fprintf(stderr, "missing principal should return NOT_FOUND, got %d\n", (int)status);
        goto cleanup;
    }
    result = 0;
cleanup:
    if (txn != NULL) {
        if (cis_db_txn_rollback(txn, &error) != CIS_OK) result = 1;
        cis_db_txn_destroy(txn);
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) result = 1;
    cis_db_destroy(db);
    if (result == 0) puts("Auth query repository integration: OK");
    return result;
}
