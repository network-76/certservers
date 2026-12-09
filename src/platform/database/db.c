/*
 * 中文模块说明：本文件实现数据库连接池、连接租约和事务生命周期。
 * 连接归还/丢弃必须依据事务最终状态，状态不确定的连接不得重新入池。
 */

#define _POSIX_C_SOURCE 200809L

#include "db_internal.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#include <mariadb/errmsg.h>
#include <mariadb/mysql.h>


static void set_error(cis_error_t *error, cis_status_t code,
                      uint32_t detail, const char *key)
{
    if (error == NULL) {
        return;
    }
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->detail_code = detail;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static char *copy_view(cis_str_view_t view, int allow_empty)
{
    char *copy;
    if (view.data == NULL || (!allow_empty && view.len == 0U) ||
        memchr(view.data, '\0', view.len) != NULL) {
        return NULL;
    }
    if (view.len == SIZE_MAX) {
        return NULL;
    }
    copy = (char *)malloc(view.len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, view.data, view.len);
    copy[view.len] = '\0';
    return copy;
}

static void wipe_password(cis_db_t *db)
{
    volatile unsigned char *p;
    size_t i;
    if (db->password == NULL) {
        return;
    }
    p = (volatile unsigned char *)db->password;
    for (i = 0U; i < db->password_len; ++i) {
        p[i] = 0U;
    }
    if (db->password_locked != 0) {
        (void)munlock(db->password, db->password_len);
    }
    free(db->password);
    db->password = NULL;
    db->password_len = 0U;
    db->password_locked = 0;
}

static void free_config(cis_db_t *db)
{
    if (db == NULL) {
        return;
    }
    free(db->endpoint);
    free(db->database);
    free(db->username);
    wipe_password(db);
}

static unsigned int timeout_seconds(uint32_t milliseconds)
{
    uint32_t seconds = milliseconds / 1000U + ((milliseconds % 1000U) != 0U ? 1U : 0U);
    if (seconds == 0U) {
        seconds = 1U;
    }
    return (unsigned int)seconds;
}

static MYSQL *connect_one(cis_db_t *db, unsigned int *mysql_error,
                           unsigned long client_flags)
{
    MYSQL *mysql;
    unsigned int timeout;

    mysql = mysql_init(NULL);
    if (mysql == NULL) {
        *mysql_error = 0U;
        return NULL;
    }

    timeout = timeout_seconds(db->connect_timeout_ms);
    if (mysql_options(mysql, MYSQL_OPT_CONNECT_TIMEOUT, &timeout) != 0) {
        *mysql_error = mysql_errno(mysql);
        mysql_close(mysql);
        return NULL;
    }
    timeout = timeout_seconds(db->read_timeout_ms);
    if (mysql_options(mysql, MYSQL_OPT_READ_TIMEOUT, &timeout) != 0) {
        *mysql_error = mysql_errno(mysql);
        mysql_close(mysql);
        return NULL;
    }
    timeout = timeout_seconds(db->write_timeout_ms);
    if (mysql_options(mysql, MYSQL_OPT_WRITE_TIMEOUT, &timeout) != 0) {
        *mysql_error = mysql_errno(mysql);
        mysql_close(mysql);
        return NULL;
    }

    if (mysql_real_connect(
            mysql,
            db->endpoint_type == CIS_DB_ENDPOINT_TCP ? db->endpoint : NULL,
            db->username,
            db->password,
            db->database,
            db->endpoint_type == CIS_DB_ENDPOINT_TCP ? db->port : 0U,
            db->endpoint_type == CIS_DB_ENDPOINT_UNIX_SOCKET ? db->endpoint : NULL,
            client_flags) == NULL) {
        *mysql_error = mysql_errno(mysql);
        mysql_close(mysql);
        return NULL;
    }

    if (mysql_set_character_set(mysql, "utf8mb4") != 0 ||
        mysql_query(mysql, "SET time_zone = '+00:00'") != 0 ||
        mysql_query(mysql, "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ") != 0) {
        *mysql_error = mysql_errno(mysql);
        mysql_close(mysql);
        return NULL;
    }

    *mysql_error = 0U;
    return mysql;
}

static cis_status_t map_connect_error(unsigned int error_code)
{
    (void)error_code;
    return CIS_ERR_DEPENDENCY_UNAVAILABLE;
}

cis_status_t cis_db_open_dedicated_session(cis_db_t *db, MYSQL **out_mysql,
                                           unsigned int *mysql_error)
{
    MYSQL *mysql;
    unsigned int error_code = 0U;

    if (out_mysql != NULL) *out_mysql = NULL;
    if (db == NULL || out_mysql == NULL || mysql_error == NULL) {
        return CIS_ERR_INVALID_ARGUMENT;
    }

    (void)pthread_mutex_lock(&db->mutex);
    if (db->closing != 0 || db->closed != 0) {
        (void)pthread_mutex_unlock(&db->mutex);
        return CIS_ERR_INVALID_STATE;
    }
    db->external_count++;
    (void)pthread_mutex_unlock(&db->mutex);

    mysql = connect_one(db, &error_code,
                        CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS);
    if (mysql == NULL) {
        (void)pthread_mutex_lock(&db->mutex);
        if (db->external_count > 0U) db->external_count--;
        (void)pthread_cond_broadcast(&db->condition);
        (void)pthread_mutex_unlock(&db->mutex);
        *mysql_error = error_code;
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }

    *out_mysql = mysql;
    *mysql_error = 0U;
    return CIS_OK;
}

void cis_db_close_dedicated_session(cis_db_t *db, MYSQL *mysql)
{
    if (db == NULL || mysql == NULL) return;
    mysql_close(mysql);
    (void)pthread_mutex_lock(&db->mutex);
    if (db->external_count > 0U) db->external_count--;
    (void)pthread_cond_broadcast(&db->condition);
    (void)pthread_mutex_unlock(&db->mutex);
}

static int make_deadline(uint32_t timeout_ms, struct timespec *deadline)
{
    if (clock_gettime(CLOCK_REALTIME, deadline) != 0) {
        return -1;
    }
    deadline->tv_sec += (time_t)(timeout_ms / 1000U);
    deadline->tv_nsec += (long)(timeout_ms % 1000U) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec += 1;
        deadline->tv_nsec -= 1000000000L;
    }
    return 0;
}

static void release_slot(cis_db_t *db, uint32_t index, int reusable)
{
    MYSQL *to_close = NULL;
    (void)pthread_mutex_lock(&db->mutex);
    if (db->slots[index].state == SLOT_LEASED) {
        if (reusable != 0 && db->closing == 0) {
            db->slots[index].state = SLOT_IDLE;
        } else {
            to_close = db->slots[index].mysql;
            db->slots[index].mysql = NULL;
            db->slots[index].state = SLOT_UNUSED;
        }
        if (db->leased_count > 0U) {
            db->leased_count--;
        }
    }
    (void)pthread_cond_broadcast(&db->condition);
    (void)pthread_mutex_unlock(&db->mutex);
    if (to_close != NULL) {
        mysql_close(to_close);
    }
}

static int txn_is_owner(const cis_db_txn_t *txn)
{
    return pthread_equal(txn->owner, pthread_self()) != 0;
}

cis_status_t cis_db_txn_handle_stmt_error(cis_db_txn_t *txn,
                                          unsigned int mysql_error)
{
    MYSQL *mysql;
    int rollback_ok;

    if (txn == NULL || !txn_is_owner(txn) || txn->state != TXN_ACTIVE ||
        (mysql_error != 1205U && mysql_error != 1213U)) {
        return CIS_ERR_INTERNAL;
    }

    mysql = cis_db_txn_mysql(txn);
    if (mysql == NULL) {
        txn->state = TXN_UNKNOWN;
        txn->release_pending = 1;
        txn->release_reusable = 0;
        return CIS_ERR_OUTCOME_UNKNOWN;
    }

    /*
     * 1205 默认只回滚当前语句；1213 通常已回滚整个事务。
     * 两种情况均显式执行 ROLLBACK，以统一事务边界。
     */
    rollback_ok = mysql_rollback(mysql) == 0;
    txn->state = rollback_ok != 0 ? TXN_ROLLED_BACK : TXN_UNKNOWN;
    txn->release_pending = 1;
    txn->release_reusable = rollback_ok;
    return rollback_ok != 0 ? CIS_ERR_RETRYABLE : CIS_ERR_OUTCOME_UNKNOWN;
}

void cis_db_txn_statement_closed(cis_db_txn_t *txn)
{
    if (txn == NULL || !txn_is_owner(txn)) {
        return;
    }
    if (txn->active_stmt_count > 0U) {
        txn->active_stmt_count--;
    }
    if (txn->active_stmt_count == 0U && txn->release_pending != 0) {
        int reusable = txn->release_reusable;
        txn->release_pending = 0;
        release_slot(txn->db, txn->slot_index, reusable);
    }
}

cis_status_t cis_db_txn_handle_stmt_connection_error(cis_db_txn_t *txn)
{
    if (txn == NULL || !txn_is_owner(txn) || txn->state != TXN_ACTIVE) {
        return CIS_ERR_OUTCOME_UNKNOWN;
    }
    txn->state = TXN_UNKNOWN;
    txn->release_pending = 1;
    txn->release_reusable = 0;
    if (txn->active_stmt_count == 0U) {
        txn->release_pending = 0;
        release_slot(txn->db, txn->slot_index, 0);
    }
    return CIS_ERR_DEPENDENCY_UNAVAILABLE;
}

cis_status_t cis_db_open(const cis_db_config_t *config,
                         cis_db_t **out_db,
                         cis_error_t *out_error)
{
    cis_db_t *db;
    uint32_t i;
    unsigned int mysql_error = 0U;

    if (out_db != NULL) {
        *out_db = NULL;
    }
    if (config == NULL || out_db == NULL ||
        config->endpoint.data == NULL || config->database.data == NULL ||
        config->username.data == NULL || config->password.data == NULL ||
        config->database.len == 0U || config->username.len == 0U ||
        config->pool_max == 0U || config->pool_min > config->pool_max ||
        config->connect_timeout_ms == 0U ||
        config->read_timeout_ms == 0U || config->write_timeout_ms == 0U) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.invalid_config");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (config->endpoint_type == CIS_DB_ENDPOINT_TCP) {
        set_error(out_error, CIS_ERR_UNSUPPORTED, 0U, "db.tcp_requires_tls");
        return CIS_ERR_UNSUPPORTED;
    }
    if (config->endpoint_type != CIS_DB_ENDPOINT_UNIX_SOCKET ||
        config->endpoint.len == 0U || config->port != 0U) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.invalid_endpoint");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    db = (cis_db_t *)calloc(1U, sizeof(*db));
    if (db == NULL) {
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.no_memory");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    db->endpoint = copy_view(config->endpoint, 0);
    db->database = copy_view(config->database, 0);
    db->username = copy_view(config->username, 0);
    db->password = copy_view(config->password, 1);
    db->password_len = config->password.len;
    db->pool_min = config->pool_min;
    db->pool_max = config->pool_max;
    db->port = config->port;
    db->endpoint_type = config->endpoint_type;
    db->connect_timeout_ms = config->connect_timeout_ms;
    db->read_timeout_ms = config->read_timeout_ms;
    db->write_timeout_ms = config->write_timeout_ms;
    if (db->endpoint == NULL || db->database == NULL ||
        db->username == NULL || db->password == NULL) {
        free_config(db);
        free(db);
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.config_copy_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    if (db->password_len > 0U) {
        if (mlock(db->password, db->password_len) != 0) {
            free_config(db);
            free(db);
            set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, (uint32_t)errno,
                      "db.password_memory_lock_failed");
            return CIS_ERR_RESOURCE_EXHAUSTED;
        }
        db->password_locked = 1;
    }

    db->slots = (db_slot_t *)calloc(db->pool_max, sizeof(*db->slots));
    if (db->slots == NULL) {
        free_config(db);
        free(db);
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.no_memory");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    if (pthread_mutex_init(&db->mutex, NULL) != 0) {
        free(db->slots);
        free_config(db);
        free(db);
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.mutex_init_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    if (pthread_cond_init(&db->condition, NULL) != 0) {
        (void)pthread_mutex_destroy(&db->mutex);
        free(db->slots);
        free_config(db);
        free(db);
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.condition_init_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }

    for (i = 0U; i < db->pool_min; ++i) {
        db->slots[i].state = SLOT_CONNECTING;
        db->slots[i].mysql = connect_one(db, &mysql_error, 0UL);
        if (db->slots[i].mysql == NULL) {
            uint32_t j;
            for (j = 0U; j < i; ++j) {
                mysql_close(db->slots[j].mysql);
            }
            (void)pthread_cond_destroy(&db->condition);
            (void)pthread_mutex_destroy(&db->mutex);
            free(db->slots);
            free_config(db);
            free(db);
            set_error(out_error, map_connect_error(mysql_error), mysql_error,
                      "db.connect_failed");
            return CIS_ERR_DEPENDENCY_UNAVAILABLE;
        }
        db->slots[i].state = SLOT_IDLE;
    }

    *out_db = db;
    set_error(out_error, CIS_OK, 0U, "ok");
    return CIS_OK;
}

cis_status_t cis_db_close(cis_db_t *db, uint32_t timeout_ms,
                          cis_error_t *out_error)
{
    struct timespec deadline;
    uint32_t i;
    int wait_result = 0;

    if (db == NULL) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.null_handle");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (make_deadline(timeout_ms, &deadline) != 0) {
        set_error(out_error, CIS_ERR_INTERNAL, (uint32_t)errno, "db.clock_failed");
        return CIS_ERR_INTERNAL;
    }

    (void)pthread_mutex_lock(&db->mutex);
    db->closing = 1;
    for (;;) {
        int connecting = 0;
        for (i = 0U; i < db->pool_max; ++i) {
            if (db->slots[i].state == SLOT_CONNECTING) {
                connecting = 1;
                break;
            }
        }
        if (db->leased_count == 0U && db->external_count == 0U && connecting == 0) {
            break;
        }
        wait_result = pthread_cond_timedwait(&db->condition, &db->mutex, &deadline);
        if (wait_result == ETIMEDOUT) {
            (void)pthread_mutex_unlock(&db->mutex);
            set_error(out_error, CIS_ERR_TIMEOUT, (uint32_t)wait_result,
                      "db.close_timeout");
            return CIS_ERR_TIMEOUT;
        }
        if (wait_result != 0) {
            (void)pthread_mutex_unlock(&db->mutex);
            set_error(out_error, CIS_ERR_INTERNAL, (uint32_t)wait_result,
                      "db.close_wait_failed");
            return CIS_ERR_INTERNAL;
        }
    }
    for (i = 0U; i < db->pool_max; ++i) {
        MYSQL *mysql = db->slots[i].mysql;
        db->slots[i].mysql = NULL;
        db->slots[i].state = SLOT_UNUSED;
        if (mysql != NULL) {
            mysql_close(mysql);
        }
    }
    db->closed = 1;
    (void)pthread_mutex_unlock(&db->mutex);
    set_error(out_error, CIS_OK, 0U, "ok");
    return CIS_OK;
}

void cis_db_destroy(cis_db_t *db)
{
    if (db == NULL || db->closed == 0) {
        return;
    }
    free(db->slots);
    free_config(db);
    (void)pthread_cond_destroy(&db->condition);
    (void)pthread_mutex_destroy(&db->mutex);
    free(db);
}

cis_status_t cis_db_txn_begin(cis_db_t *db,
                              const cis_db_txn_options_t *options,
                              cis_db_txn_t **out_txn,
                              cis_error_t *out_error)
{
    struct timespec deadline;
    uint32_t i;
    int wait_result = 0;
    MYSQL *mysql = NULL;
    unsigned int mysql_error = 0U;
    cis_db_txn_t *txn;

    if (out_txn != NULL) {
        *out_txn = NULL;
    }
    if (db == NULL || options == NULL || out_txn == NULL ||
        options->read_only > 1U ||
        (options->isolation_level != CIS_DB_ISOLATION_DEFAULT &&
         options->isolation_level != CIS_DB_ISOLATION_READ_COMMITTED)) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.invalid_txn_args");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (make_deadline(db->connect_timeout_ms, &deadline) != 0) {
        set_error(out_error, CIS_ERR_INTERNAL, (uint32_t)errno, "db.clock_failed");
        return CIS_ERR_INTERNAL;
    }

    (void)pthread_mutex_lock(&db->mutex);
    for (;;) {
        if (db->closing != 0) {
            (void)pthread_mutex_unlock(&db->mutex);
            set_error(out_error, CIS_ERR_INVALID_STATE, 0U, "db.closing");
            return CIS_ERR_INVALID_STATE;
        }
        for (i = 0U; i < db->pool_max; ++i) {
            if (db->slots[i].state == SLOT_IDLE) {
                db->slots[i].state = SLOT_LEASED;
                db->leased_count++;
                mysql = db->slots[i].mysql;
                break;
            }
        }
        if (mysql != NULL) {
            break;
        }
        for (i = 0U; i < db->pool_max; ++i) {
            if (db->slots[i].state == SLOT_UNUSED) {
                db->slots[i].state = SLOT_CONNECTING;
                break;
            }
        }
        if (i < db->pool_max) {
            (void)pthread_mutex_unlock(&db->mutex);
            mysql = connect_one(db, &mysql_error, 0UL);
            (void)pthread_mutex_lock(&db->mutex);
            if (mysql == NULL) {
                db->slots[i].state = SLOT_UNUSED;
                (void)pthread_cond_broadcast(&db->condition);
                (void)pthread_mutex_unlock(&db->mutex);
                set_error(out_error, map_connect_error(mysql_error), mysql_error,
                          "db.connect_failed");
                return CIS_ERR_DEPENDENCY_UNAVAILABLE;
            }
            if (db->closing != 0) {
                db->slots[i].state = SLOT_UNUSED;
                (void)pthread_cond_broadcast(&db->condition);
                (void)pthread_mutex_unlock(&db->mutex);
                mysql_close(mysql);
                set_error(out_error, CIS_ERR_INVALID_STATE, 0U, "db.closing");
                return CIS_ERR_INVALID_STATE;
            }
            db->slots[i].mysql = mysql;
            db->slots[i].state = SLOT_LEASED;
            db->leased_count++;
            break;
        }
        wait_result = pthread_cond_timedwait(&db->condition, &db->mutex, &deadline);
        if (wait_result == ETIMEDOUT) {
            (void)pthread_mutex_unlock(&db->mutex);
            set_error(out_error, CIS_ERR_TIMEOUT, (uint32_t)wait_result,
                      "db.pool_wait_timeout");
            return CIS_ERR_TIMEOUT;
        }
        if (wait_result != 0) {
            (void)pthread_mutex_unlock(&db->mutex);
            set_error(out_error, CIS_ERR_INTERNAL, (uint32_t)wait_result,
                      "db.pool_wait_failed");
            return CIS_ERR_INTERNAL;
        }
    }
    (void)pthread_mutex_unlock(&db->mutex);

    txn = (cis_db_txn_t *)calloc(1U, sizeof(*txn));
    if (txn == NULL) {
        release_slot(db, i, 1);
        set_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U, "db.no_memory");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    /* 仅在调用方显式要求时设置下一事务隔离级别，不改变连接池默认行为。 */
    if (options->isolation_level == CIS_DB_ISOLATION_READ_COMMITTED &&
        mysql_query(mysql,
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED") != 0) {
        mysql_error = mysql_errno(mysql);
        release_slot(db, i, 0);
        free(txn);
        set_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE, mysql_error,
                  "db.isolation_level_setup_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    if (mysql_query(mysql, options->read_only != 0U
                              ? "START TRANSACTION READ ONLY"
                              : "START TRANSACTION") != 0) {
        mysql_error = mysql_errno(mysql);
        release_slot(db, i, 0);
        free(txn);
        set_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE, mysql_error,
                  "db.begin_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    txn->db = db;
    txn->slot_index = i;
    txn->owner = pthread_self();
    txn->state = TXN_ACTIVE;
    txn->isolation_level = options->isolation_level;
    txn->read_only = options->read_only;
    *out_txn = txn;
    set_error(out_error, CIS_OK, 0U, "ok");
    return CIS_OK;
}

/* 返回事务隔离级别；该字段创建后不可变，可安全供事务所有者读取。 */
cis_db_isolation_level_t cis_db_txn_get_isolation_level(
    const cis_db_txn_t *txn)
{
    return txn != NULL ? txn->isolation_level : CIS_DB_ISOLATION_DEFAULT;
}

/* 返回只读标记；无效句柄按只读处理，避免错误路径意外执行写操作。 */
uint8_t cis_db_txn_is_read_only(const cis_db_txn_t *txn)
{
    return txn != NULL ? txn->read_only : 1U;
}

cis_status_t cis_db_txn_commit(cis_db_txn_t *txn, cis_error_t *out_error)
{
    MYSQL *mysql;
    if (txn == NULL || !txn_is_owner(txn)) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.txn_wrong_owner");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (txn->state != TXN_ACTIVE || txn->active_stmt_count != 0U) {
        set_error(out_error, CIS_ERR_INVALID_STATE, txn->active_stmt_count, "db.txn_not_active_or_has_statements");
        return CIS_ERR_INVALID_STATE;
    }
    mysql = txn->db->slots[txn->slot_index].mysql;
    if (mysql_commit(mysql) != 0) {
        unsigned int error_code = mysql_errno(mysql);
        txn->state = TXN_UNKNOWN;
        release_slot(txn->db, txn->slot_index, 0);
        set_error(out_error, CIS_ERR_OUTCOME_UNKNOWN, error_code,
                  "db.commit_outcome_unknown");
        return CIS_ERR_OUTCOME_UNKNOWN;
    }
    txn->state = TXN_COMMITTED;
    release_slot(txn->db, txn->slot_index, 1);
    set_error(out_error, CIS_OK, 0U, "ok");
    return CIS_OK;
}

cis_status_t cis_db_txn_rollback(cis_db_txn_t *txn, cis_error_t *out_error)
{
    MYSQL *mysql;
    if (txn == NULL || !txn_is_owner(txn)) {
        set_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U, "db.txn_wrong_owner");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (txn->state != TXN_ACTIVE || txn->active_stmt_count != 0U) {
        set_error(out_error, CIS_ERR_INVALID_STATE, txn->active_stmt_count, "db.txn_not_active_or_has_statements");
        return CIS_ERR_INVALID_STATE;
    }
    mysql = txn->db->slots[txn->slot_index].mysql;
    if (mysql_rollback(mysql) != 0) {
        unsigned int error_code = mysql_errno(mysql);
        txn->state = TXN_UNKNOWN;
        release_slot(txn->db, txn->slot_index, 0);
        set_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE, error_code,
                  "db.rollback_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    txn->state = TXN_ROLLED_BACK;
    release_slot(txn->db, txn->slot_index, 1);
    set_error(out_error, CIS_OK, 0U, "ok");
    return CIS_OK;
}

void cis_db_txn_destroy(cis_db_txn_t *txn)
{
    if (txn == NULL) {
        return;
    }
    if (!txn_is_owner(txn) || txn->active_stmt_count != 0U) {
        return;
    }
    if (txn->state == TXN_ACTIVE && txn_is_owner(txn)) {
        MYSQL *mysql = txn->db->slots[txn->slot_index].mysql;
        int reusable = mysql_rollback(mysql) == 0;
        txn->state = reusable != 0 ? TXN_ROLLED_BACK : TXN_UNKNOWN;
        release_slot(txn->db, txn->slot_index, reusable);
    }
    free(txn);
}
