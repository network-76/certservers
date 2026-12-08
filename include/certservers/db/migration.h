#ifndef CERTSERVERS_DB_MIGRATION_H
#define CERTSERVERS_DB_MIGRATION_H

#include <stdint.h>

#include "certservers/db/db.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Applies ordered, single-statement SQL migrations from a trusted directory.
 * Applied migration files are immutable and verified by SHA-256.
 */
cis_status_t cis_db_migration_status(
    cis_db_t *db,
    uint64_t *out_schema_version,
    cis_error_t *out_error
);

cis_status_t cis_db_migrate(
    cis_db_t *db,
    cis_str_view_t migration_directory,
    uint64_t *out_schema_version,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_DB_MIGRATION_H */
