#include "certservers/db/db.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char endpoint[] = "127.0.0.1";
    static const char database[] = "cis";
    static const char username[] = "cis";
    static const char password[] = "not-used";
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    cis_db_txn_options_t options = {0U};

    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_TCP;
    config.endpoint.data = endpoint;
    config.endpoint.len = sizeof(endpoint) - 1U;
    config.database.data = database;
    config.database.len = sizeof(database) - 1U;
    config.username.data = username;
    config.username.len = sizeof(username) - 1U;
    config.password.data = password;
    config.password.len = sizeof(password) - 1U;
    config.port = 3306U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 1000U;
    config.read_timeout_ms = 1000U;
    config.write_timeout_ms = 1000U;

    if (cis_db_open(&config, &db, &error) != CIS_ERR_UNSUPPORTED ||
        db != NULL || error.code != CIS_ERR_UNSUPPORTED) {
        fputs("TCP must be rejected until TLS configuration is implemented\n", stderr);
        return 1;
    }

    if (cis_db_txn_begin(NULL, &options, NULL, &error) != CIS_ERR_INVALID_ARGUMENT) {
        fputs("invalid transaction arguments were not rejected\n", stderr);
        return 1;
    }

    puts("database API validation: OK");
    return 0;
}
