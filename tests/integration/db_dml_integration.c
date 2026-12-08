#define _POSIX_C_SOURCE 200809L

#include "certservers/db/statement.h"

#include <inttypes.h>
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

static int report_failure(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            where, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

static cis_status_t execute_sql(cis_db_txn_t *txn, const char *sql,
                                cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_stmt_prepare(txn, view_of(sql), &stmt, error);
    if (status == CIS_OK) {
        status = cis_db_stmt_execute(stmt, error);
    }
    if (stmt != NULL) {
        cis_db_stmt_destroy(stmt);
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
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_txn_options_t options = {0U};
    cis_db_value_t value;
    cis_error_t error;
    uint64_t affected = 0U;
    uint64_t insert_id = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("database integration environment is incomplete\n", stderr);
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

    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        return report_failure("open", &error);
    }
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        report_failure("begin", &error);
        goto cleanup;
    }

    if (execute_sql(txn,
        "CREATE TEMPORARY TABLE cis_db_dml_test ("
        "id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,"
        "name VARCHAR(64) NOT NULL UNIQUE"
        ") ENGINE=InnoDB", &error) != CIS_OK) {
        report_failure("create temporary table", &error);
        goto cleanup;
    }

    if (cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_db_dml_test (name) VALUES (?)"),
        &stmt, &error) != CIS_OK) {
        report_failure("prepare insert", &error);
        goto cleanup;
    }

    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = view_of("first-row");
    if (cis_db_stmt_bind(stmt, 0U, &value, &error) != CIS_OK ||
        cis_db_stmt_execute(stmt, &error) != CIS_OK) {
        report_failure("insert first row", &error);
        goto cleanup;
    }
    if (cis_db_stmt_rows_affected(stmt, &affected, &error) != CIS_OK ||
        affected != 1U ||
        cis_db_stmt_last_insert_id(stmt, &insert_id, &error) != CIS_OK ||
        insert_id == 0U) {
        fprintf(stderr, "DML metadata mismatch: affected=%" PRIu64
                        " insert_id=%" PRIu64 "\n", affected, insert_id);
        goto cleanup;
    }
    cis_db_stmt_destroy(stmt);
    stmt = NULL;

    if (cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_db_dml_test (name) VALUES (?)"),
        &stmt, &error) != CIS_OK) {
        report_failure("prepare duplicate insert", &error);
        goto cleanup;
    }
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = view_of("first-row");
    if (cis_db_stmt_bind(stmt, 0U, &value, &error) != CIS_OK) {
        report_failure("bind duplicate value", &error);
        goto cleanup;
    }
    if (cis_db_stmt_execute(stmt, &error) != CIS_ERR_CONFLICT ||
        error.detail_code != 1062U) {
        fprintf(stderr, "duplicate key was not mapped to CONFLICT: "
                        "status=%d detail=%u\n",
                (int)error.code, error.detail_code);
        goto cleanup;
    }
    cis_db_stmt_destroy(stmt);
    stmt = NULL;

    if (cis_db_stmt_prepare(txn,
        view_of("INSERT INTO cis_db_dml_test (name) VALUES (?)"),
        &stmt, &error) != CIS_OK) {
        report_failure("prepare NULL insert", &error);
        goto cleanup;
    }
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_NULL;
    if (cis_db_stmt_bind(stmt, 0U, &value, &error) != CIS_OK) {
        report_failure("bind NULL value", &error);
        goto cleanup;
    }
    if (cis_db_stmt_execute(stmt, &error) != CIS_ERR_INTEGRITY ||
        error.detail_code != 1048U) {
        fprintf(stderr, "NOT NULL violation was not mapped to INTEGRITY: "
                        "status=%d detail=%u\n",
                (int)error.code, error.detail_code);
        goto cleanup;
    }
    cis_db_stmt_destroy(stmt);
    stmt = NULL;

    if (cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("commit", &error);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (stmt != NULL) {
        cis_db_stmt_destroy(stmt);
    }
    if (txn != NULL) {
        if (result != 0) {
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
    }
    if (db != NULL) {
        if (cis_db_close(db, 3000U, &error) != CIS_OK) {
            if (result == 0) {
                report_failure("close", &error);
                result = 1;
            }
        }
        cis_db_destroy(db);
    }
    if (result == 0) {
        puts("MariaDB DML and error mapping integration: OK");
    }
    return result;
}
