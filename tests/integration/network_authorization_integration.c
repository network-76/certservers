#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/network_authorization.h"
#include "certservers/repository/directory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cis_str_view_t view_of(const char *value)
{
    cis_str_view_t view;
    view.data = value;
    view.len = strlen(value);
    return view;
}

static int fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            where, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

static cis_status_t set_source_enabled(cis_db_txn_t *txn, uint64_t source_id,
                                           uint8_t enabled, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        view_of("UPDATE cis_directory_source SET enabled=? WHERE id=?"),
        &stmt, error);
    if (status == CIS_OK) {
        memset(&value, 0, sizeof(value));
        value.type = CIS_DB_VALUE_BOOL;
        value.as.boolean = enabled;
        status = cis_db_stmt_bind(stmt, 0U, &value, error);
    }
    if (status == CIS_OK) {
        memset(&value, 0, sizeof(value));
        value.type = CIS_DB_VALUE_U64;
        value.as.u64 = source_id;
        status = cis_db_stmt_bind(stmt, 1U, &value, error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

static cis_status_t insert_source(cis_db_txn_t *txn, uint64_t *out_id,
                                  cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_directory_source "
                "(source_code,display_name,source_type,endpoint,base_dn,"
                "external_id_attribute,tls_mode) VALUES (?,?,1,?,?,?,1)"),
        &stmt, error);
    if (status != CIS_OK) return status;

    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = view_of("repo-test-directory");
    status = cis_db_stmt_bind(stmt, 0U, &value, error);
    value.as.text = view_of("Repository Test Directory");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 1U, &value, error);
    value.as.text = view_of("ldaps://directory.example.test");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 2U, &value, error);
    value.as.text = view_of("dc=example,dc=test");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 3U, &value, error);
    value.as.text = view_of("entryUUID");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 4U, &value, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_last_insert_id(stmt, out_id, error);
    cis_db_stmt_destroy(stmt);
    return status;
}

static cis_status_t insert_group(cis_db_txn_t *txn, uint64_t source_id,
                                 uint64_t *out_id, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_directory_group_ref "
                "(source_id,external_object_id,group_kind,display_name,"
                "distinguished_name,sync_state,is_active) VALUES (?,?,1,?,?,1,1)"),
        &stmt, error);
    if (status != CIS_OK) return status;

    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = source_id;
    status = cis_db_stmt_bind(stmt, 0U, &value, error);
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = view_of("group-entry-uuid-001");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 1U, &value, error);
    value.as.text = view_of("Wireless Employees");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 2U, &value, error);
    value.as.text = view_of("cn=Wireless Employees,ou=Groups,dc=example,dc=test");
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 3U, &value, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_last_insert_id(stmt, out_id, error);
    cis_db_stmt_destroy(stmt);
    return status;
}

static cis_status_t cleanup_test_rows(cis_db_txn_t *txn, cis_error_t *error)
{
    static const char *const statements[] = {
        "DELETE FROM cis_network_group_authorization",
        "DELETE FROM cis_directory_group_ref WHERE source_id IN "
        "(SELECT id FROM cis_directory_source WHERE source_code='repo-test-directory')",
        "DELETE FROM cis_directory_source WHERE source_code='repo-test-directory'",
        "DELETE FROM cis_as_network WHERE network_code='repo-test-network'"
    };
    size_t i;
    for (i = 0U; i < sizeof(statements) / sizeof(statements[0]); ++i) {
        cis_db_stmt_t *stmt = NULL;
        cis_str_view_t sql = view_of(statements[i]);
        cis_status_t status = cis_db_stmt_prepare(txn, sql, &stmt, error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
        if (stmt != NULL) cis_db_stmt_destroy(stmt);
        if (status != CIS_OK) return status;
    }
    return CIS_OK;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_as_network_input_t input;
    cis_as_network_record_t records[8];
    uint64_t source_id = 0U;
    uint64_t group_id = 0U;
    uint64_t network_id = 0U;
    uint64_t duplicate_id = 0U;
    size_t record_count = 0U;
    uint8_t allowed = 0U;
    cis_status_t status;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("network authorization integration environment is incomplete\n", stderr);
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

    if (cis_db_open(&config, &db, &error) != CIS_OK) return fail("open", &error);
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fail("begin", &error);
        goto cleanup;
    }
    if (cleanup_test_rows(txn, &error) != CIS_OK ||
        insert_source(txn, &source_id, &error) != CIS_OK ||
        insert_group(txn, source_id, &group_id, &error) != CIS_OK) {
        fail("directory fixture setup", &error);
        goto cleanup;
    }

    /* 用完整快照验证稳定外部 ID 的幂等 upsert 和同步状态转换。 */
    {
        cis_directory_group_snapshot_t group_snapshot;
        group_snapshot.external_object_id = view_of("group-entry-uuid-001");
        group_snapshot.group_kind = 1U;
        group_snapshot.display_name = view_of("Wireless Employees Updated");
        group_snapshot.distinguished_name =
            view_of("cn=Wireless Employees,ou=Groups,dc=example,dc=test");
        if (cis_directory_sync_begin(txn, source_id, &error) != CIS_OK ||
            cis_directory_sync_upsert_group(txn, source_id, &group_snapshot,
                                            &error) != CIS_OK ||
            cis_directory_sync_complete(txn, source_id, &error) != CIS_OK) {
            fail("directory snapshot sync", &error);
            goto cleanup;
        }
    }

    input.network_code = view_of("repo-test-network");
    input.network_name = view_of("Repository Test Network");
    input.description = view_of("Network authorization repository integration");
    if (cis_network_authorization_create_as_network(
            txn, &input, &network_id, &error) != CIS_OK || network_id == 0U) {
        fail("create AS network", &error);
        goto cleanup;
    }
    status = cis_network_authorization_create_as_network(
        txn, &input, &duplicate_id, &error);
    if (status != CIS_ERR_CONFLICT) {
        fputs("duplicate AS network code was not mapped to conflict\n", stderr);
        goto cleanup;
    }

    if (cis_network_authorization_set_group_network(
            txn, group_id, network_id, 1U, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 1U) {
        fail("enable group network authorization", &error);
        goto cleanup;
    }

    /* 完整快照中缺失的旧组必须失效；再次出现时沿用原数据库 ID。 */
    if (cis_directory_sync_begin(txn, source_id, &error) != CIS_OK ||
        cis_directory_sync_complete(txn, source_id, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 0U) {
        fail("directory group disappearance", &error);
        goto cleanup;
    }
    {
        cis_directory_group_snapshot_t group_snapshot;
        group_snapshot.external_object_id = view_of("group-entry-uuid-001");
        group_snapshot.group_kind = 1U;
        group_snapshot.display_name = view_of("Wireless Employees Updated");
        group_snapshot.distinguished_name =
            view_of("cn=Wireless Employees,ou=Groups,dc=example,dc=test");
        if (cis_directory_sync_begin(txn, source_id, &error) != CIS_OK ||
            cis_directory_sync_upsert_group(txn, source_id, &group_snapshot,
                                            &error) != CIS_OK ||
            cis_directory_sync_complete(txn, source_id, &error) != CIS_OK ||
            cis_network_authorization_is_group_allowed(
                txn, group_id, network_id, &allowed, &error) != CIS_OK ||
            allowed != 1U) {
            fail("directory group reappearance", &error);
            goto cleanup;
        }
    }
    if (cis_directory_sync_mark_failed(txn, source_id, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 0U) {
        fail("directory sync fail-closed", &error);
        goto cleanup;
    }
    {
        cis_directory_group_snapshot_t group_snapshot;
        group_snapshot.external_object_id = view_of("group-entry-uuid-001");
        group_snapshot.group_kind = 1U;
        group_snapshot.display_name = view_of("Wireless Employees Updated");
        group_snapshot.distinguished_name =
            view_of("cn=Wireless Employees,ou=Groups,dc=example,dc=test");
        if (cis_directory_sync_begin(txn, source_id, &error) != CIS_OK ||
            cis_directory_sync_upsert_group(txn, source_id, &group_snapshot,
                                            &error) != CIS_OK ||
            cis_directory_sync_complete(txn, source_id, &error) != CIS_OK ||
            cis_network_authorization_is_group_allowed(
                txn, group_id, network_id, &allowed, &error) != CIS_OK ||
            allowed != 1U) {
            fail("directory sync recovery", &error);
            goto cleanup;
        }
    }

    if (cis_directory_cis_directory_set_source_enabled(txn, source_id, 0U, &error) != CIS_OK ||
        cis_network_authorization_set_group_network(
            txn, group_id, network_id, 1U, &error) != CIS_ERR_INVALID_STATE ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 0U ||
        cis_directory_set_source_enabled(txn, source_id, 1U, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 1U) {
        fail("directory source state enforcement", &error);
        goto cleanup;
    }

    if (cis_network_authorization_set_as_network_enabled(
            txn, network_id, 0U, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 0U) {
        fail("disable AS network", &error);
        goto cleanup;
    }
    if (cis_network_authorization_set_as_network_enabled(
            txn, network_id, 1U, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 1U) {
        fail("re-enable AS network", &error);
        goto cleanup;
    }
    if (cis_network_authorization_set_group_network(
            txn, group_id, network_id, 0U, &error) != CIS_OK ||
        cis_network_authorization_is_group_allowed(
            txn, group_id, network_id, &allowed, &error) != CIS_OK ||
        allowed != 0U) {
        fail("disable group network authorization", &error);
        goto cleanup;
    }

    memset(records, 0, sizeof(records));
    if (cis_network_authorization_list_as_networks(
            txn, 0U, 8U, records, 8U, &record_count, &error) != CIS_OK ||
        record_count != 1U ||
        records[0].id != network_id ||
        strcmp(records[0].network_code, "repo-test-network") != 0 ||
        strcmp(records[0].network_name, "Repository Test Network") != 0 ||
        records[0].enabled != 1U) {
        fail("list AS networks", &error);
        goto cleanup;
    }

    if (cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("commit", &error);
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
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Network authorization repository integration: OK");
    return result;
}
