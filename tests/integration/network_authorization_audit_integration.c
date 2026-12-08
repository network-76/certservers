/*
 * 集成测试验证应用用例层把网络配置和成功审计写入绑定在同一事务：
 * 正常操作两者同时存在；审计输入校验失败时，业务记录必须回滚。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/application/network_authorization.h"
#include "certservers/db/statement.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cis_str_view_t view_of(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

static int fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

static cis_status_t scalar_count(cis_db_t *db, const char *sql,
                                 const char *parameter, uint64_t *count,
                                 cis_error_t *error)
{
    cis_db_txn_options_t options = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t bind;
    cis_db_value_t column;
    cis_db_fetch_result_t fetched;
    cis_status_t status = cis_db_txn_begin(db, &options, &txn, error);
    if (status == CIS_OK) status = cis_db_stmt_prepare(
        txn, view_of(sql), &stmt, error);
    memset(&bind, 0, sizeof(bind));
    bind.type = CIS_DB_VALUE_TEXT;
    bind.as.text = view_of(parameter);
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &bind, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &column, error);
    if (status == CIS_OK) {
        if (column.type == CIS_DB_VALUE_U64) *count = column.as.u64;
        else if (column.type == CIS_DB_VALUE_I64 && column.as.i64 >= 0)
            *count = (uint64_t)column.as.i64;
        else status = CIS_ERR_INTEGRITY;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
        else (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    return status;
}

static cis_status_t remove_fixture(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_txn_begin(db, &options, &txn, error);
    const char *sql =
        "DELETE FROM cis_audit_event WHERE "
        "(action_code IN ('network.as_network.create','network.as_network.enable',"
        "'network.as_network.disable') AND object_id IN "
        "(SELECT CAST(id AS CHAR) FROM cis_as_network WHERE network_code IN "
        "('app-audit-test-network','app-audit-rollback-network'))) OR "
        "(object_type='network_group_authorization' AND action_code LIKE "
        "'network.group_authorization.%' AND object_id IN "
        "(SELECT CONCAT(g.id,':',n.id) FROM cis_directory_group_ref g "
        "JOIN cis_network_group_authorization a ON a.directory_group_id=g.id "
        "JOIN cis_as_network n ON n.id=a.as_network_id WHERE g.source_id IN "
        "(SELECT id FROM cis_directory_source WHERE source_code='app-audit-test-directory')))";
    if (status == CIS_OK) status = cis_db_stmt_prepare(txn, view_of(sql), &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    stmt = NULL;
    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("DELETE FROM cis_network_group_authorization WHERE directory_group_id IN "
                "(SELECT id FROM cis_directory_group_ref WHERE source_id IN "
                "(SELECT id FROM cis_directory_source WHERE source_code='app-audit-test-directory'))"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    stmt = NULL;
    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("DELETE FROM cis_directory_group_ref WHERE source_id IN "
                "(SELECT id FROM cis_directory_source WHERE source_code='app-audit-test-directory')"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    stmt = NULL;
    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("DELETE FROM cis_directory_source WHERE source_code='app-audit-test-directory'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    stmt = NULL;
    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("DELETE FROM cis_as_network WHERE network_code IN "
                "('app-audit-test-network','app-audit-rollback-network')"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
        else (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    return status;
}

static cis_status_t create_directory_fixture(cis_db_t *db,
                                            uint64_t *source_id,
                                            uint64_t *group_id,
                                            cis_error_t *error)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_status_t status = cis_db_txn_begin(db, &options, &txn, error);

    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_directory_source "
                "(source_code,display_name,source_type,endpoint,base_dn,"
                "external_id_attribute,tls_mode) VALUES (?,?,1,?,?,?,1)"),
        &stmt, error);
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = view_of("app-audit-test-directory");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &value, error);
    value.as.text = view_of("Application Audit Test Directory");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 1U, &value, error);
    value.as.text = view_of("ldaps://directory.example.test");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 2U, &value, error);
    value.as.text = view_of("dc=example,dc=test");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 3U, &value, error);
    value.as.text = view_of("entryUUID");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 4U, &value, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_last_insert_id(stmt, source_id, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    stmt = NULL;

    if (status == CIS_OK) status = cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_directory_group_ref "
                "(source_id,external_object_id,group_kind,display_name,"
                "distinguished_name,sync_state,is_active) "
                "SELECT id,'app-audit-group-uuid',1,'Application Audit Group',"
                "'cn=Application Audit Group,dc=example,dc=test',1,1 "
                "FROM cis_directory_source WHERE source_code='app-audit-test-directory'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_last_insert_id(stmt, group_id, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
        else (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    return status;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    cis_as_network_input_t input;
    cis_operation_context_t context;
    uint64_t network_id = 0U;
    uint64_t source_id = 0U;
    uint64_t group_id = 0U;
    uint64_t count = 0U;
    char oversized_actor[CIS_AUDIT_ACTOR_ID_MAX + 2U];
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) return 2;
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
    if (cis_db_open(&config, &db, &error) != CIS_OK) return fail("open", &error);
    if (remove_fixture(db, &error) != CIS_OK) {
        fail("remove fixture", &error);
        goto cleanup;
    }

    memset(&context, 0, sizeof(context));
    context.actor_type = CIS_AUDIT_ACTOR_USER;
    context.actor_id = view_of("integration-admin");
    context.source_address = view_of("192.0.2.20");
    context.request_id = view_of("network-audit-request-01");
    context.correlation_id = view_of("network-audit-correlation-01");
    input.network_code = view_of("app-audit-test-network");
    input.network_name = view_of("Application Audit Test Network");
    input.description = view_of("transaction integration");
    if (cis_network_service_create_as_network(
            db, &input, &context, &network_id, &error) != CIS_OK ||
        network_id == 0U) {
        fail("create with audit", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "network.as_network.create", &count, &error) != CIS_OK || count != 1U) {
        fail("committed audit event", &error);
        goto cleanup;
    }

    if (create_directory_fixture(db, &source_id, &group_id, &error) != CIS_OK ||
        cis_network_service_set_group_network(
            db, group_id, network_id, 1U, &context, &error) != CIS_OK ||
        cis_network_service_set_group_network(
            db, group_id, network_id, 0U, &context, &error) != CIS_OK) {
        fail("audited group network authorization changes", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "network.group_authorization.enable", &count, &error) != CIS_OK || count != 1U) {
        fail("group authorization enable audit", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "network.group_authorization.disable", &count, &error) != CIS_OK || count != 1U) {
        fail("group authorization disable audit", &error);
        goto cleanup;
    }

    if (cis_directory_service_set_source_enabled(
            db, source_id, 0U, &context, &error) != CIS_OK ||
        cis_directory_service_set_source_enabled(
            db, source_id, 1U, &context, &error) != CIS_OK) {
        fail("audited directory source state changes", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "directory.source.disable", &count, &error) != CIS_OK || count != 1U) {
        fail("directory source disable audit", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "directory.source.enable", &count, &error) != CIS_OK || count != 1U) {
        fail("directory source enable audit", &error);
        goto cleanup;
    }

    if (cis_network_service_set_as_network_enabled(
            db, network_id, 0U, &context, &error) != CIS_OK ||
        cis_network_service_set_as_network_enabled(
            db, network_id, 1U, &context, &error) != CIS_OK) {
        fail("audited network enable state changes", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "network.as_network.disable", &count, &error) != CIS_OK || count != 1U) {
        fail("disable audit event", &error);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_audit_event WHERE action_code=?",
        "network.as_network.enable", &count, &error) != CIS_OK || count != 1U) {
        fail("enable audit event", &error);
        goto cleanup;
    }

    /* 故意传入超长操作者 ID，让审计写入失败，检查业务变更没有提交。 */
    memset(oversized_actor, 'x', sizeof(oversized_actor) - 1U);
    oversized_actor[sizeof(oversized_actor) - 1U] = '\0';
    context.actor_id = view_of(oversized_actor);
    input.network_code = view_of("app-audit-rollback-network");
    input.network_name = view_of("Must Roll Back");
    if (cis_network_service_create_as_network(
            db, &input, &context, &network_id, &error) !=
        CIS_ERR_INVALID_ARGUMENT) {
        fputs("invalid audit context did not abort business operation\n", stderr);
        goto cleanup;
    }
    if (scalar_count(db,
        "SELECT COUNT(*) FROM cis_as_network WHERE network_code=?",
        "app-audit-rollback-network", &count, &error) != CIS_OK || count != 0U) {
        fail("business row rollback after audit failure", &error);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (remove_fixture(db, &error) != CIS_OK) {
        if (result == 0) fail("cleanup", &error);
        result = 1;
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Network authorization audit integration: OK");
    return result;
}
