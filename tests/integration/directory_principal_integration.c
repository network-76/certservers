/*
 * 集成测试目的：验证目录身份按“来源命名空间 + eidmpUserID”幂等映射。
 * 测试在单个事务中重复取得主体，验证相同身份返回同一 ID、不同目录来源不会冲突，最终回滚。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/db/db.h"
#include "certservers/repository/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 将 C 字符串转换为借用视图。 */
static cis_str_view_t directory_identity_view(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

/* 输出测试位置和稳定错误键。 */
static int directory_identity_fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

/* 验证同一目录身份幂等取得主体，且不同目录来源具有独立命名空间。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_auth_principal_input_t first = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER,
        {"directory:source-a", 18U}, {"eidmp-user-0001", 15U}, {"Employee One", 12U}
    };
    cis_auth_principal_input_t other_source = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER,
        {"directory:source-b", 18U}, {"eidmp-user-0001", 15U}, {"Employee One", 12U}
    };
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    uint64_t first_id = 0U, repeated_id = 0U, other_id = 0U;
    int result = 1;
    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("directory identity integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = directory_identity_view(socket_path);
    config.database = directory_identity_view(database);
    config.username = directory_identity_view(username);
    config.password = directory_identity_view(password);
    config.pool_min = 1U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return directory_identity_fail("open database", &error);
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        directory_identity_fail("begin transaction", &error);
        goto cleanup;
    }
    if (cis_auth_repository_get_or_create_directory_principal(
            txn, &first, &first_id, &error) != CIS_OK || first_id == 0U) {
        directory_identity_fail("create directory principal", &error);
        goto cleanup;
    }
    if (cis_auth_repository_get_or_create_directory_principal(
            txn, &first, &repeated_id, &error) != CIS_OK || repeated_id != first_id) {
        directory_identity_fail("repeat directory principal", &error);
        goto cleanup;
    }
    if (cis_auth_repository_get_or_create_directory_principal(
            txn, &other_source, &other_id, &error) != CIS_OK ||
        other_id == 0U || other_id == first_id) {
        directory_identity_fail("isolate directory source namespace", &error);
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
