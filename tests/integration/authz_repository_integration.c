/*
 * 集成测试目的：验证统一授权 Repository 对角色权限、账号状态和授权范围
 * 执行服务端判定，并且明确拒绝与数据库错误使用不同返回语义。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/authorization.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 将测试字符串转换为只读视图。 */
static cis_str_view_t view_of(const char *text)
{
    return (cis_str_view_t){text, strlen(text)};
}

/* 输出失败位置和结构化错误。 */
static int fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

/* 执行仅包含固定测试 SQL 的语句，并在返回前释放语句对象。 */
static cis_status_t execute_sql(cis_db_txn_t *txn, const char *sql,
                                cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_stmt_prepare(
        txn, view_of(sql), &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 读取测试主体自增 ID，确保后续授权分配使用真实数据库标识。 */
static cis_status_t read_principal_id(cis_db_txn_t *txn, uint64_t *out_id,
                                      cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        view_of("SELECT id FROM cis_auth_principal "
                "WHERE identity_namespace='local' "
                "AND external_subject_id='authz-test-principal'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW)
        status = CIS_ERR_NOT_FOUND;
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

/* 验证授权允许/拒绝结果，避免将拒绝误报为数据库执行失败。 */
static int expect_check(cis_db_txn_t *txn, uint64_t principal_id,
                        const char *permission, const char *resource,
                        cis_authz_scope_t scope, uint8_t expected,
                        cis_error_t *error)
{
    uint8_t allowed = 9U;
    cis_status_t status = cis_authz_repository_check(
        txn, principal_id, view_of(permission), view_of(resource),
        &scope, &allowed, error);
    if (status != CIS_OK || allowed != expected) {
        fprintf(stderr, "authorization result mismatch: permission=%s "
                "expected=%u actual=%u status=%d\n",
                permission, (unsigned int)expected, (unsigned int)allowed,
                (int)status);
        return 1;
    }
    return 0;
}

/* 运行授权 Repository 集成测试，覆盖全局权限、对象范围、未知权限和禁用账号。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_txn_options_t write_options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_options_t read_options = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_authz_scope_t network_scope = {
        CIS_AUTH_SCOPE_AS_NETWORK, {"as-network-1", 12U}
    };
    cis_authz_scope_t other_network_scope = {
        CIS_AUTH_SCOPE_AS_NETWORK, {"as-network-2", 12U}
    };
    cis_authz_scope_t global_scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    uint64_t principal_id = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("authorization integration environment is incomplete\n", stderr);
        return 2;
    }

    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return fail("open", &error);

    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK ||
        execute_sql(txn,
            "INSERT INTO cis_auth_principal "
            "(principal_type,identity_namespace,external_subject_id,"
            "display_name,enabled,authz_version) "
            "VALUES (1,'local','authz-test-principal','Authz Test',1,1)",
            &error) != CIS_OK ||
        read_principal_id(txn, &principal_id, &error) != CIS_OK ||
        execute_sql(txn,
            "INSERT INTO cis_admin_account "
            "(principal_id,login_name,password_hash,account_status) "
            "VALUES ((SELECT id FROM cis_auth_principal "
            "WHERE identity_namespace='local' "
            "AND external_subject_id='authz-test-principal'),"
            "'authz-test-admin','test-only-placeholder',1)",
            &error) != CIS_OK ||
        execute_sql(txn,
            "INSERT INTO cis_auth_principal_role "
            "(principal_id,role_id,scope_type,scope_object_id,enabled) "
            "SELECT (SELECT id FROM cis_auth_principal "
            "WHERE identity_namespace='local' "
            "AND external_subject_id='authz-test-principal'),"
            "id,2,'as-network-1',1 FROM cis_auth_role "
            "WHERE role_code='operator'",
            &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("create authorization fixtures", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK) {
        fail("begin authorization checks", &error);
        goto cleanup;
    }
    if (expect_check(txn, principal_id, "certificate.issue", "certificate",
                     network_scope, 1U, &error) != 0 ||
        expect_check(txn, principal_id, "certificate.issue", "certificate",
                     other_network_scope, 0U, &error) != 0 ||
        expect_check(txn, principal_id, "audit.event.read", "audit_event",
                     network_scope, 0U, &error) != 0 ||
        expect_check(txn, principal_id, "key.manage", "key",
                     global_scope, 0U, &error) != 0) {
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK ||
        execute_sql(txn,
            "UPDATE cis_admin_account SET account_status=2 "
            "WHERE login_name='authz-test-admin'", &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("disable test account", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK) {
        fail("begin disabled account check", &error);
        goto cleanup;
    }
    if (expect_check(txn, principal_id, "certificate.issue", "certificate",
                     network_scope, 0U, &error) != 0) {
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;
    result = 0;

cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (cis_db_txn_begin(db, &write_options, &txn, &error) == CIS_OK) {
        (void)execute_sql(txn,
            "DELETE FROM cis_auth_principal_role WHERE principal_id="
            "(SELECT id FROM cis_auth_principal WHERE identity_namespace='local' "
            "AND external_subject_id='authz-test-principal')", NULL);
        (void)execute_sql(txn,
            "DELETE FROM cis_admin_account WHERE login_name='authz-test-admin'", NULL);
        (void)execute_sql(txn,
            "DELETE FROM cis_auth_principal WHERE identity_namespace='local' "
            "AND external_subject_id='authz-test-principal'", NULL);
        if (cis_db_txn_commit(txn, &error) != CIS_OK) result = 1;
        cis_db_txn_destroy(txn);
        txn = NULL;
    } else {
        result = 1;
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Authorization repository integration: OK");
    return result;
}
