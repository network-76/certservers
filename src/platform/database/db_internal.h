#ifndef CIS_DB_INTERNAL_H
#define CIS_DB_INTERNAL_H

#include "certservers/platform/database/db.h"

#include <pthread.h>
#include <stdint.h>

#include <mariadb/mysql.h>

typedef enum {
    SLOT_UNUSED = 0,
    SLOT_CONNECTING = 1,
    SLOT_IDLE = 2,
    SLOT_LEASED = 3
} slot_state_t;

typedef struct {
    MYSQL *mysql;
    slot_state_t state;
} db_slot_t;

struct cis_db {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    db_slot_t *slots;
    uint32_t pool_min;
    uint32_t pool_max;
    uint32_t leased_count;
    uint32_t external_count;
    int closing;
    int closed;
    char *endpoint;
    char *database;
    char *username;
    char *password;
    size_t password_len;
    int password_locked;
    uint16_t port;
    cis_db_endpoint_type_t endpoint_type;
    uint32_t connect_timeout_ms;
    uint32_t read_timeout_ms;
    uint32_t write_timeout_ms;
};

typedef enum {
    TXN_ACTIVE = 1,
    TXN_COMMITTED = 2,
    TXN_ROLLED_BACK = 3,
    TXN_UNKNOWN = 4
} txn_state_t;

struct cis_db_txn {
    cis_db_t *db;
    uint32_t slot_index;
    pthread_t owner;
    txn_state_t state;
    cis_db_isolation_level_t isolation_level;
    uint8_t read_only;
    uint32_t active_stmt_count;
    int release_pending;
    int release_reusable;
};

cis_status_t cis_db_open_dedicated_session(cis_db_t *db, MYSQL **out_mysql,
                                           unsigned int *mysql_error);
void cis_db_close_dedicated_session(cis_db_t *db, MYSQL *mysql);

cis_status_t cis_db_txn_handle_stmt_error(cis_db_txn_t *txn,
                                          unsigned int mysql_error);
void cis_db_txn_statement_closed(cis_db_txn_t *txn);
cis_status_t cis_db_txn_handle_stmt_connection_error(cis_db_txn_t *txn);

static inline MYSQL *cis_db_txn_mysql(cis_db_txn_t *txn)
{
    if (txn == NULL || txn->db == NULL || txn->slot_index >= txn->db->pool_max) {
        return NULL;
    }
    return txn->db->slots[txn->slot_index].mysql;
}

#endif
