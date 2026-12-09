/*
 * 中文接口说明：语句对象属于创建它的事务和线程；TEXT/BYTES 结果视图仅在当前行有效，
 * 调用方需要长期保存结果时必须自行复制数据。
 */
#ifndef CERTSERVERS_PLATFORM_DATABASE_STATEMENT_H
#define CERTSERVERS_DB_STATEMENT_H

#include <stddef.h>
#include <stdint.h>

#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/common/status.h"
#include "certservers/common/string.h"
#include "certservers/common/types.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_db_stmt cis_db_stmt_t;

typedef enum {
    CIS_DB_VALUE_NULL = 0,
    CIS_DB_VALUE_BOOL = 1,
    CIS_DB_VALUE_I64 = 2,
    CIS_DB_VALUE_U64 = 3,
    CIS_DB_VALUE_F64 = 4,
    CIS_DB_VALUE_TEXT = 5,
    CIS_DB_VALUE_BYTES = 6,
    CIS_DB_VALUE_TIMESTAMP_UTC_MS = 7
} cis_db_value_type_t;

typedef struct {
    cis_db_value_type_t type;
    union {
        uint8_t boolean;
        int64_t i64;
        uint64_t u64;
        double f64;
        cis_str_view_t text;
        cis_bytes_view_t bytes;
        cis_timestamp_t timestamp_utc_ms;
    } as;
} cis_db_value_t;

typedef enum {
    CIS_DB_FETCH_ROW = 0,
    CIS_DB_FETCH_DONE = 1
} cis_db_fetch_result_t;

/*
 * SQL must be repository-owned, parameterized, and contain exactly one
 * statement. Multi-statement execution is not supported.
 */
cis_status_t cis_db_stmt_prepare(
    cis_db_txn_t *txn,
    cis_str_view_t sql,
    cis_db_stmt_t **out_stmt,
    cis_error_t *out_error
);

/* Parameter indexes are zero-based. TEXT/BYTES inputs are copied on bind. */
cis_status_t cis_db_stmt_bind(
    cis_db_stmt_t *stmt,
    size_t parameter_index,
    const cis_db_value_t *value,
    cis_error_t *out_error
);

cis_status_t cis_db_stmt_execute(
    cis_db_stmt_t *stmt,
    cis_error_t *out_error
);

/* Fetch returns CIS_OK and sets ROW or DONE; DONE is not an error. */
cis_status_t cis_db_stmt_fetch(
    cis_db_stmt_t *stmt,
    cis_db_fetch_result_t *out_result,
    cis_error_t *out_error
);

/* Column indexes are zero-based; TEXT/BYTES views expire on next fetch/reset. */
cis_status_t cis_db_stmt_column(
    cis_db_stmt_t *stmt,
    size_t column_index,
    cis_db_value_t *out_value,
    cis_error_t *out_error
);

cis_status_t cis_db_stmt_rows_affected(
    cis_db_stmt_t *stmt,
    uint64_t *out_rows,
    cis_error_t *out_error
);

cis_status_t cis_db_stmt_last_insert_id(
    cis_db_stmt_t *stmt,
    uint64_t *out_id,
    cis_error_t *out_error
);

cis_status_t cis_db_stmt_reset(
    cis_db_stmt_t *stmt,
    cis_error_t *out_error
);

/* Destroy all statements before committing/rolling back their transaction. */
void cis_db_stmt_destroy(cis_db_stmt_t *stmt);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_DB_STATEMENT_H */
