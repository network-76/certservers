#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/migration.h"
#include "certservers/db/statement.h"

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

static int verify_probe_table(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    uint64_t count = UINT64_MAX;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        cis_db_stmt_prepare(txn, view_of("SELECT COUNT(*) FROM cis_migration_probe"),
                            &stmt, error) != CIS_OK ||
        cis_db_stmt_execute(stmt, error) != CIS_OK ||
        cis_db_stmt_fetch(stmt, &fetched, error) != CIS_OK ||
        fetched != CIS_DB_FETCH_ROW ||
        cis_db_stmt_column(stmt, 0U, &value, error) != CIS_OK) {
        goto cleanup;
    }
    if (value.type == CIS_DB_VALUE_U64) {
        count = value.as.u64;
    } else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        count = (uint64_t)value.as.i64;
    } else {
        goto cleanup;
    }
    if (count != 0U) goto cleanup;
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (result == 0) {
            if (cis_db_txn_commit(txn, error) != CIS_OK) result = 1;
        } else {
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
    }
    return result;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    const char *migration_directory = getenv("CIS_TEST_MIGRATIONS_DIR");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    uint64_t version = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL || username == NULL ||
        password == NULL || migration_directory == NULL) {
        fputs("database migration integration environment is incomplete\n", stderr);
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
        return fail("open", &error);
    }
    if (cis_db_migrate(db, view_of(migration_directory), &version, &error) != CIS_OK ||
        version != 1U) {
        fail("first migration", &error);
        goto cleanup;
    }
    version = 0U;
    if (cis_db_migrate(db, view_of(migration_directory), &version, &error) != CIS_OK ||
        version != 1U) {
        fail("repeat migration", &error);
        goto cleanup;
    }
    if (verify_probe_table(db, &error) != 0) {
        fail("verify migrated table", &error);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("MariaDB schema migration integration: OK");
    return result;
}
