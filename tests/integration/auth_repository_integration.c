/*
 * 集成测试目的：验证身份与权限 Repository 的主体、账号、角色分配写操作，
 * 并通过统一授权查询验证变更立即生效。全部测试数据在事务回滚时清理。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"
#include "certservers/repository/authorization.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cis_str_view_t auth_test_view(const char *s)
{
    return (cis_str_view_t){s, strlen(s)};
}

static int auth_test_fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

static cis_status_t auth_test_role_id(cis_db_txn_t *txn, uint64_t *out_id,
                                      cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        auth_test_view("SELECT id FROM cis_auth_role WHERE role_code='operator'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK) {
        if (value.type == CIS_DB_VALUE_U64) *out_id = value.as.u64;
        else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
            *out_id = (uint64_t)value.as.i64;
        else status = CIS_ERR_INTEGRITY;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}


static cis_status_t auth_test_admin_role_id(cis_db_txn_t *txn,
                                            uint64_t *out_id,
                                            cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        auth_test_view("SELECT id FROM cis_auth_role WHERE role_code='administrator'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK) {
        if (value.type == CIS_DB_VALUE_U64) *out_id = value.as.u64;
        else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
            *out_id = (uint64_t)value.as.i64;
        else status = CIS_ERR_INTEGRITY;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

static int auth_test_check(cis_db_txn_t *txn, uint64_t principal_id,
                           uint8_t expected, cis_error_t *error)
{
    const cis_authz_scope_t scope = {
        CIS_AUTH_SCOPE_AS_NETWORK, {"auth-test-net", 13U}
    };
    uint8_t allowed = 9U;
    cis_status_t status = cis_authz_repository_check(
        txn, principal_id, auth_test_view("certificate.issue"),
        auth_test_view("certificate"), &scope, &allowed, error);
    if (status != CIS_OK || allowed != expected) {
        fprintf(stderr, "unexpected authz result: status=%d expected=%u got=%u\n",
                (int)status, (unsigned int)expected, (unsigned int)allowed);
        return 1;
    }
    return 0;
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
    cis_auth_principal_input_t principal = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN,
        {"local", 5U},
        {"auth-repository-integration", 27U},
        {"Repository Test", 15U}
    };
    uint64_t principal_id = 0U;
    uint64_t role_id = 0U;
    uint64_t admin_role_id = 0U;
    uint64_t guard_principal_id = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("auth repository integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = auth_test_view(socket_path);
    config.database = auth_test_view(database);
    config.username = auth_test_view(username);
    config.password = auth_test_view(password);
    config.pool_min = 1U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return auth_test_fail("open", &error);
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        auth_test_fail("begin", &error);
        goto cleanup;
    }
    if (cis_auth_repository_create_principal(txn, &principal,
            &principal_id, &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(txn, principal_id,
            auth_test_view("auth-repo-test"),
            auth_test_view("$test-only-not-a-real-password-hash"), &error) != CIS_OK ||
        auth_test_role_id(txn, &role_id, &error) != CIS_OK ||
        cis_auth_repository_assign_role(txn, principal_id, role_id, 2U,
            auth_test_view("auth-test-net"), &error) != CIS_OK) {
        auth_test_fail("create principal/account/assignment", &error);
        goto cleanup;
    }
    if (auth_test_check(txn, principal_id, 1U, &error) != 0) goto cleanup;

    if (cis_auth_repository_set_admin_account_status(txn, principal_id, 2U,
            &error) != CIS_OK) {
        auth_test_fail("disable admin account", &error);
        goto cleanup;
    }
    if (auth_test_check(txn, principal_id, 0U, &error) != 0) goto cleanup;

    if (cis_auth_repository_set_admin_account_status(txn, principal_id, 1U,
            &error) != CIS_OK ||
        cis_auth_repository_set_admin_account_status(txn, principal_id, 1U,
            &error) != CIS_OK ||
        cis_auth_repository_set_role_enabled(txn, role_id, 1U, &error) != CIS_OK ||
        cis_auth_repository_set_role_enabled(txn, role_id, 1U, &error) != CIS_OK ||
        cis_auth_repository_revoke_role(txn, principal_id, role_id, 2U,
            auth_test_view("auth-test-net"), &error) != CIS_OK) {
        auth_test_fail("restore account and revoke assignment", &error);
        goto cleanup;
    }
    if (auth_test_check(txn, principal_id, 0U, &error) != 0) goto cleanup;

    if (cis_auth_repository_assign_role(txn, principal_id, role_id, 2U,
            auth_test_view("auth-test-net"), &error) != CIS_OK ||
        cis_auth_repository_set_principal_enabled(txn, principal_id, 0U,
            &error) != CIS_OK) {
        auth_test_fail("disable principal", &error);
        goto cleanup;
    }
    if (auth_test_check(txn, principal_id, 0U, &error) != 0) goto cleanup;


    {
        cis_auth_principal_input_t guard_principal = {
            CIS_AUTH_PRINCIPAL_LOCAL_ADMIN,
            {"local", 5U},
            {"auth-repository-admin-guard", 27U},
            {"Admin Guard", 11U}
        };
        cis_str_view_t global_scope = {"", 0U};
        if (cis_auth_repository_create_principal(txn, &guard_principal,
                &guard_principal_id, &error) != CIS_OK ||
            cis_auth_repository_create_admin_account(txn, guard_principal_id,
                auth_test_view("auth-guard-test"),
                auth_test_view("$test-only-not-a-real-password-hash"), &error) != CIS_OK ||
            auth_test_admin_role_id(txn, &admin_role_id, &error) != CIS_OK ||
            cis_auth_repository_assign_role(txn, guard_principal_id,
                admin_role_id, 1U, global_scope, &error) != CIS_OK) {
            auth_test_fail("create last administrator fixture", &error);
            goto cleanup;
        }
        if (cis_auth_repository_revoke_role(txn, guard_principal_id,
                admin_role_id, 1U, global_scope, &error) != CIS_ERR_INVALID_STATE) {
            fputs("last global administrator revocation was not blocked\n", stderr);
            goto cleanup;
        }
        if (cis_auth_repository_set_principal_enabled(txn,
                guard_principal_id, 0U, &error) != CIS_ERR_INVALID_STATE) {
            fputs("last global administrator disable was not blocked\n", stderr);
            goto cleanup;
        }
        if (cis_auth_repository_set_admin_account_status(txn,
                guard_principal_id, 2U, &error) != CIS_ERR_INVALID_STATE) {
            fputs("last global administrator account disable was not blocked\n", stderr);
            goto cleanup;
        }
        {
            cis_auth_principal_input_t directory_admin = {
                CIS_AUTH_PRINCIPAL_DIRECTORY_USER,
                {"directory:test", 14U},
                {"eidmp-user-001", 14U},
                {"Directory Admin", 15U}
            };
            uint64_t directory_admin_id = 0U;
            if (cis_auth_repository_create_principal(txn, &directory_admin,
                    &directory_admin_id, &error) != CIS_OK ||
                cis_auth_repository_assign_role(txn, directory_admin_id,
                    admin_role_id, 1U, global_scope, &error) != CIS_OK) {
                auth_test_fail("create directory administrator", &error);
                goto cleanup;
            }
            if (cis_auth_repository_create_admin_account(txn, directory_admin_id,
                    auth_test_view("must-not-be-created"),
                    auth_test_view("$test-only-placeholder"), &error) !=
                    CIS_ERR_INVALID_STATE) {
                fputs("directory principal incorrectly received a local password account\\n", stderr);
                goto cleanup;
            }
            if (cis_auth_repository_revoke_role(txn, guard_principal_id,
                    admin_role_id, 1U, global_scope, &error) != CIS_OK) {
                auth_test_fail("revoke local admin while directory admin remains", &error);
                goto cleanup;
            }
            if (cis_auth_repository_set_principal_enabled(txn,
                    directory_admin_id, 0U, &error) != CIS_ERR_INVALID_STATE) {
                fputs("last directory administrator disable was not blocked\\n", stderr);
                goto cleanup;
            }
        }
        if (cis_auth_repository_set_role_enabled(txn, admin_role_id, 0U,
                &error) != CIS_ERR_INVALID_STATE) {
            fputs("built-in administrator role disable was not blocked\\n", stderr);
            goto cleanup;
        }
    }

    result = 0;
cleanup:
    if (txn != NULL) {
        if (cis_db_txn_rollback(txn, &error) != CIS_OK) {
            auth_test_fail("rollback", &error);
            result = 1;
        }
        cis_db_txn_destroy(txn);
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        auth_test_fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Auth repository integration: OK");
    return result;
}
