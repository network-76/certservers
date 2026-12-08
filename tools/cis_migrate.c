#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/migration.h"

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

static void usage(const char *program)
{
    fprintf(stderr,
        "Usage: %s [--status] [--migrations DIR]\n"
        "Required environment: CIS_DB_SOCKET, CIS_DB_NAME, "
        "CIS_DB_USER, CIS_DB_PASSWORD\n",
        program);
}

static int report_error(const char *operation, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            operation, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

int main(int argc, char **argv)
{
    const char *socket_path = getenv("CIS_DB_SOCKET");
    const char *database = getenv("CIS_DB_NAME");
    const char *username = getenv("CIS_DB_USER");
    const char *password = getenv("CIS_DB_PASSWORD");
    const char *migration_directory = getenv("CIS_MIGRATIONS_DIR");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    uint64_t schema_version = 0U;
    int i;
    int status_only = 0;
    int result = 1;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--status") == 0) {
            status_only = 1;
            continue;
        }
        if (strcmp(argv[i], "--migrations") == 0 && i + 1 < argc) {
            migration_directory = argv[++i];
            continue;
        }
        usage(argv[0]);
        return 2;
    }

    if (socket_path == NULL || database == NULL || username == NULL ||
        password == NULL || (status_only == 0 && migration_directory == NULL)) {
        usage(argv[0]);
        return 2;
    }

    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 5000U;
    config.read_timeout_ms = 5000U;
    config.write_timeout_ms = 5000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        return report_error("database open", &error);
    }
    if (status_only != 0) {
        if (cis_db_migration_status(db, &schema_version, &error) != CIS_OK) {
            report_error("database migration status", &error);
            goto cleanup;
        }
        if (schema_version == 0U) {
            puts("Database schema has not been initialized.");
        } else {
            printf("Database schema version: %" PRIu64 "\n", schema_version);
        }
    } else {
        if (cis_db_migrate(db, view_of(migration_directory),
                           &schema_version, &error) != CIS_OK) {
            report_error("database migration", &error);
            goto cleanup;
        }
        printf("Database schema is up to date (version=%" PRIu64 ").\n",
               schema_version);
    }
    result = 0;

cleanup:
    if (cis_db_close(db, 5000U, &error) != CIS_OK) {
        report_error("database close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    return result;
}
