/*
 * 集成测试目的：验证审计查询应用服务的授权边界、结果深拷贝和访问审计。
 * 管理员/审计员权限由数据库内置角色决定；操作员必须被拒绝且拒绝事件可被审计员查询。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/application/audit_query.h"
#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"
#include "certservers/repository/audit.h"
#include "principal_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 将 C 字符串转换为借用视图。 */
static cis_str_view_t audit_app_test_view(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

/* 输出失败位置和稳定错误键。 */
static int audit_app_test_fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

/* 绑定无符号整数参数。 */
static cis_status_t audit_app_test_bind_u64(cis_db_stmt_t *stmt, size_t index,
                                            uint64_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 按角色编码读取内置角色 ID，不依赖数据库自增 ID。 */
static cis_status_t audit_app_test_role_id(cis_db_txn_t *txn,
                                           const char *role_code,
                                           uint64_t *out_id,
                                           cis_error_t *error)
{
    char sql[128];
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    cis_status_t status;
    int length = snprintf(sql, sizeof(sql),
        "SELECT id FROM cis_auth_role WHERE role_code='%s'", role_code);
    if (length < 0 || (size_t)length >= sizeof(sql)) return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, (size_t)length}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64)
        *out_id = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        *out_id = (uint64_t)value.as.i64;
    else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 读取主体授权版本，供测试创建服务端不透明主体句柄。 */
static cis_status_t audit_app_test_authz_version(cis_db_txn_t *txn,
                                                  uint64_t principal_id,
                                                  uint64_t *out_version,
                                                  cis_error_t *error)
{
    const char sql[] = "SELECT authz_version FROM cis_auth_principal WHERE id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = audit_app_test_bind_u64(stmt, 0U, principal_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64)
        *out_version = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        *out_version = (uint64_t)value.as.i64;
    else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 删除测试主体角色分配和主体记录；保留不可变审计事件。 */
static cis_status_t audit_app_test_cleanup(cis_db_t *db,
                                           uint64_t first_id,
                                           uint64_t second_id,
                                           cis_error_t *error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    const char *sql[] = {
        "DELETE FROM cis_auth_principal_role WHERE principal_id=?",
        "DELETE FROM cis_auth_principal WHERE id=?"
    };
    uint64_t ids[2] = {first_id, second_id};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_txn_begin(db, &options, &txn, error);
    size_t row, statement;
    for (row = 0U; status == CIS_OK && row < 2U; ++row) {
        for (statement = 0U; status == CIS_OK && statement < 2U; ++statement) {
            status = cis_db_stmt_prepare(txn,
                audit_app_test_view(sql[statement]), &stmt, error);
            if (status == CIS_OK)
                status = audit_app_test_bind_u64(stmt, 0U, ids[row], error);
            if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
            if (stmt != NULL) {
                cis_db_stmt_destroy(stmt);
                stmt = NULL;
            }
        }
    }
    if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
    else if (txn != NULL) (void)cis_db_txn_rollback(txn, NULL);
    if (txn != NULL) cis_db_txn_destroy(txn);
    return status;
}

/* 验证审计员可查询、操作员被拒绝、拒绝事件被记录且结果脱离事务后仍有效。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_config_t db_config;
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_auth_principal_input_t auditor_input = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER,
        {"directory:audit-query-test", 26U},
        {"audit-query-auditor", 19U}, {"Audit Query Auditor", 19U}
    };
    cis_auth_principal_input_t operator_input = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER,
        {"directory:audit-query-test", 26U},
        {"audit-query-operator", 20U}, {"Audit Query Operator", 20U}
    };
    cis_audit_event_t seed_event;
    cis_audit_query_filter_t filter;
    cis_audit_query_context_t context;
    cis_audit_query_result_t result;
    cis_audit_query_service_t *service = NULL;
    cis_auth_principal_t *auditor = NULL, *operator_principal = NULL;
    uint64_t auditor_id = 0U, operator_id = 0U;
    uint64_t auditor_role = 0U, operator_role = 0U;
    uint64_t auditor_version = 0U, operator_version = 0U;
    uint64_t seed_event_id = 0U;
    char operator_id_text[32];
    struct timespec now;
    cis_status_t status;
    int result_code = 1;
    memset(&result, 0, sizeof(result));
    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("audit query application integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&db_config, 0, sizeof(db_config));
    db_config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    db_config.endpoint = audit_app_test_view(socket_path);
    db_config.database = audit_app_test_view(database);
    db_config.username = audit_app_test_view(username);
    db_config.password = audit_app_test_view(password);
    db_config.pool_min = 1U;
    db_config.pool_max = 2U;
    db_config.connect_timeout_ms = 3000U;
    db_config.read_timeout_ms = 3000U;
    db_config.write_timeout_ms = 3000U;
    if (cis_db_open(&db_config, &db, &error) != CIS_OK)
        return audit_app_test_fail("open database", &error);
    status = cis_db_txn_begin(db, &options, &txn, &error);
    if (status != CIS_OK) {
        audit_app_test_fail("begin fixture transaction", &error);
        goto cleanup;
    }
    status = cis_auth_repository_create_principal(txn, &auditor_input,
                                                   &auditor_id, &error);
    if (status == CIS_OK) status = cis_auth_repository_create_principal(
        txn, &operator_input, &operator_id, &error);
    if (status == CIS_OK) status = audit_app_test_role_id(
        txn, "auditor", &auditor_role, &error);
    if (status == CIS_OK) status = audit_app_test_role_id(
        txn, "operator", &operator_role, &error);
    if (status == CIS_OK) status = cis_auth_repository_assign_role(
        txn, auditor_id, auditor_role, 1U, (cis_str_view_t){NULL, 0U}, &error);
    if (status == CIS_OK) status = cis_auth_repository_assign_role(
        txn, operator_id, operator_role, 1U, (cis_str_view_t){NULL, 0U}, &error);
    if (status == CIS_OK) status = audit_app_test_authz_version(
        txn, auditor_id, &auditor_version, &error);
    if (status == CIS_OK) status = audit_app_test_authz_version(
        txn, operator_id, &operator_version, &error);
    if (status == CIS_OK && clock_gettime(CLOCK_REALTIME, &now) != 0)
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    if (status == CIS_OK) {
        memset(&seed_event, 0, sizeof(seed_event));
        seed_event.occurred_at_utc_ms = (cis_timestamp_t)now.tv_sec * 1000 +
                                        (cis_timestamp_t)(now.tv_nsec / 1000000L);
        seed_event.actor_type = CIS_AUDIT_ACTOR_SYSTEM_TASK;
        seed_event.actor_id = audit_app_test_view("audit-query-test");
        seed_event.action_code = audit_app_test_view("test.seed");
        seed_event.object_type = audit_app_test_view("audit_query_test");
        seed_event.object_id = audit_app_test_view("seed");
        seed_event.result_code = CIS_AUDIT_RESULT_SUCCESS;
        status = cis_audit_append_event(txn, &seed_event, &seed_event_id, &error);
    }
    if (status == CIS_OK) status = cis_db_txn_commit(txn, &error);
    else (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status != CIS_OK) {
        audit_app_test_fail("create query fixture", &error);
        goto cleanup;
    }
    status = cis_auth_principal_create_internal(auditor_id, auditor_version,
                                                 &auditor, &error);
    if (status == CIS_OK) status = cis_auth_principal_create_internal(
        operator_id, operator_version, &operator_principal, &error);
    if (status == CIS_OK) status = cis_audit_query_service_create(db, &service, &error);
    if (status != CIS_OK) {
        audit_app_test_fail("create query service", &error);
        goto cleanup;
    }
    memset(&filter, 0, sizeof(filter));
    filter.object_type = audit_app_test_view("audit_query_test");
    filter.object_id = audit_app_test_view("seed");
    filter.page_size = 1U;
    memset(&context, 0, sizeof(context));
    context.source_address = audit_app_test_view("127.0.0.1");
    context.request_id = audit_app_test_view("audit-query-app-test");
    memset(&result, 0, sizeof(result));
    status = cis_audit_query_execute(service, auditor, &filter, &context,
                                     &result, &error);
    if (status != CIS_OK || result.count != 1U ||
        strcmp(result.items[0].object_id, "seed") != 0 ||
        result.items[0].event_id != seed_event_id) {
        audit_app_test_fail("auditor query and deep copy", &error);
        goto cleanup;
    }
    cis_audit_query_result_destroy(&result);
    status = cis_audit_query_execute(service, operator_principal, &filter,
                                     &context, &result, &error);
    if (status != CIS_ERR_PERMISSION_DENIED || result.items != NULL ||
        result.count != 0U) {
        fputs("operator unexpectedly received audit query results\n", stderr);
        goto cleanup;
    }
    (void)snprintf(operator_id_text, sizeof(operator_id_text), "%llu",
                   (unsigned long long)operator_id);
    memset(&filter, 0, sizeof(filter));
    filter.action_code = audit_app_test_view("audit.query.denied");
    filter.actor_id = audit_app_test_view(operator_id_text);
    filter.page_size = 10U;
    status = cis_audit_query_execute(service, auditor, &filter, &context,
                                     &result, &error);
    if (status != CIS_OK || result.count != 1U ||
        result.items[0].result_code != CIS_AUDIT_RESULT_DENIED) {
        audit_app_test_fail("auditor reads denied access event", &error);
        goto cleanup;
    }
    result_code = 0;
cleanup:
    cis_audit_query_result_destroy(&result);
    if (service != NULL) cis_audit_query_service_destroy(service);
    if (auditor != NULL) cis_auth_principal_release(auditor);
    if (operator_principal != NULL) cis_auth_principal_release(operator_principal);
    if (db != NULL && (auditor_id != 0U || operator_id != 0U)) {
        if (audit_app_test_cleanup(db, auditor_id, operator_id, &error) != CIS_OK)
            result_code = 1;
    }
    if (db != NULL) {
        (void)cis_db_close(db, 5000U, NULL);
        cis_db_destroy(db);
    }
    return result_code;
}
