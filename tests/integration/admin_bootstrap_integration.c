/*
 * 集成测试目的：验证首次管理员初始化原子创建账号与全局管理员角色，并拒绝重复初始化。
 * 测试在 READ COMMITTED 事务内运行，最终回滚以保持共享测试数据库干净。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/db/db.h"
#include "certservers/repository/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 将 C 字符串转换为借用视图。 */
static cis_str_view_t admin_bootstrap_test_view(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

/* 输出集成测试失败位置和稳定错误键。 */
static int admin_bootstrap_test_fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

/* 执行一次首次管理员初始化测试，并确认同一数据库事务内第二次调用被拒绝。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    const cis_auth_principal_input_t first = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN, {"local", 5U},
        {"bootstrap-test-identity-1", 25U}, {"Bootstrap Test", 14U}
    };
    const cis_auth_principal_input_t second = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN, {"local", 5U},
        {"bootstrap-test-identity-2", 25U}, {"Bootstrap Test 2", 16U}
    };
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    uint64_t principal_id = 0U, second_id = 0U;
    int result = 1;
    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("admin bootstrap integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = admin_bootstrap_test_view(socket_path);
    config.database = admin_bootstrap_test_view(database);
    config.username = admin_bootstrap_test_view(username);
    config.password = admin_bootstrap_test_view(password);
    config.pool_min = 1U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return admin_bootstrap_test_fail("open database", &error);
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        admin_bootstrap_test_fail("begin transaction", &error);
        goto cleanup;
    }
    if (cis_auth_repository_bootstrap_first_admin(
            txn, &first, admin_bootstrap_test_view("bootstrap-test"),
            admin_bootstrap_test_view("$test-only-placeholder-hash"),
            &principal_id, &error) != CIS_OK || principal_id == 0U) {
        admin_bootstrap_test_fail("create first administrator", &error);
        goto cleanup;
    }
    if (cis_auth_repository_bootstrap_first_admin(
            txn, &second, admin_bootstrap_test_view("bootstrap-test-second"),
            admin_bootstrap_test_view("$test-only-placeholder-hash"),
            &second_id, &error) != CIS_ERR_INVALID_STATE || second_id != 0U) {
        fputs("second administrator bootstrap was not rejected\n", stderr);
        goto cleanup;
    }
    result = 0;
cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (db != NULL) {
        (void)cis_db_close(db, 5000U, NULL);
        cis_db_destroy(db);
    }
    return result;
}
