/*
 * 中文接口说明：数据库管理器与事务句柄均为不透明对象；事务由应用用例拥有，
 * Repository 仅借用事务。提交结果不确定时不得将业务写操作当作普通失败重试。
 */
#ifndef CERTSERVERS_PLATFORM_DATABASE_DB_H
#define CERTSERVERS_PLATFORM_DATABASE_DB_H

#include <stdint.h>

#include "certservers/common/error.h"
#include "certservers/common/status.h"
#include "certservers/common/string.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_db cis_db_t;
typedef struct cis_db_txn cis_db_txn_t;

typedef enum {
    CIS_DB_ENDPOINT_UNIX_SOCKET = 1,
    CIS_DB_ENDPOINT_TCP = 2
} cis_db_endpoint_type_t;

typedef struct {
    cis_db_endpoint_type_t endpoint_type;
    cis_str_view_t endpoint; /* socket path or host name */
    uint16_t port;            /* TCP only; ignored for Unix socket */
    cis_str_view_t database;
    cis_str_view_t username;
    cis_str_view_t password;  /* borrowed only during cis_db_open */
    uint32_t pool_min;
    uint32_t pool_max;
    uint32_t connect_timeout_ms;
    uint32_t read_timeout_ms;
    uint32_t write_timeout_ms;
} cis_db_config_t;

typedef enum {
    CIS_DB_ISOLATION_DEFAULT = 0,       /* 使用 MariaDB 服务端默认隔离级别 */
    CIS_DB_ISOLATION_READ_COMMITTED = 1 /* 每条一致性读语句读取最新已提交版本 */
} cis_db_isolation_level_t;

typedef struct {
    uint8_t read_only; /* 0=false, 1=true */
    cis_db_isolation_level_t isolation_level;
} cis_db_txn_options_t;

/* Opens the pool. Configuration strings are borrowed for this call only. */
cis_status_t cis_db_open(
    const cis_db_config_t *config,
    cis_db_t **out_db,
    cis_error_t *out_error
);

/* Stops accepting work and waits up to timeout_ms for leased transactions. */
cis_status_t cis_db_close(
    cis_db_t *db,
    uint32_t timeout_ms,
    cis_error_t *out_error
);

/* Destroys the manager after a successful close. */
void cis_db_destroy(cis_db_t *db);

/* Begins a transaction and leases one connection to the current thread. */
cis_status_t cis_db_txn_begin(
    cis_db_t *db,
    const cis_db_txn_options_t *options,
    cis_db_txn_t **out_txn,
    cis_error_t *out_error
);

/* 返回事务创建时指定的隔离级别；无效句柄返回 DEFAULT。 */
cis_db_isolation_level_t cis_db_txn_get_isolation_level(
    const cis_db_txn_t *txn
);

/* 返回事务是否只读；无效句柄返回 1，按失败关闭处理。 */
uint8_t cis_db_txn_is_read_only(const cis_db_txn_t *txn);

/* Only the transaction owner may commit or roll back. */
cis_status_t cis_db_txn_commit(
    cis_db_txn_t *txn,
    cis_error_t *out_error
);

cis_status_t cis_db_txn_rollback(
    cis_db_txn_t *txn,
    cis_error_t *out_error
);

/* Destroy never commits; an active transaction is rolled back best-effort. */
void cis_db_txn_destroy(cis_db_txn_t *txn);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_PLATFORM_DATABASE_DB_H */
