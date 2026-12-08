#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    cis_db_t *db;
    int failed;
} worker_context_t;

static cis_str_view_t view_of(const char *value)
{
    cis_str_view_t view;
    view.data = value;
    view.len = strlen(value);
    return view;
}

static void *transaction_worker(void *argument)
{
    worker_context_t *context = (worker_context_t *)argument;
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_status_t status;

    status = cis_db_txn_begin(context->db, &options, &txn, &error);
    if (status != CIS_OK) {
        context->failed = 1;
        return NULL;
    }
    status = cis_db_txn_commit(txn, &error);
    if (status != CIS_OK) {
        context->failed = 1;
    }
    cis_db_txn_destroy(txn);
    return NULL;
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

typedef struct {
    cis_db_t *db;
    pthread_barrier_t *barrier;
    int first_id;
    cis_status_t second_status;
    cis_status_t commit_status;
    unsigned int detail_code;
    int failed;
} deadlock_worker_context_t;

static void *deadlock_worker(void *argument)
{
    deadlock_worker_context_t *context = (deadlock_worker_context_t *)argument;
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    char sql[128];
    int barrier_status;

    if (cis_db_txn_begin(context->db, &options, &txn, &error) != CIS_OK) {
        context->failed = 1;
        return NULL;
    }

    (void)snprintf(sql, sizeof(sql),
        "UPDATE cis_db_deadlock_test SET value = value + 1 WHERE id = %d",
        context->first_id);
    if (execute_sql(txn, sql, &error) != CIS_OK) {
        context->failed = 1;
        cis_db_txn_destroy(txn);
        return NULL;
    }

    barrier_status = pthread_barrier_wait(context->barrier);
    if (barrier_status != 0 && barrier_status != PTHREAD_BARRIER_SERIAL_THREAD) {
        context->failed = 1;
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
        return NULL;
    }

    (void)snprintf(sql, sizeof(sql),
        "UPDATE cis_db_deadlock_test SET value = value + 1 WHERE id = %d",
        context->first_id == 1 ? 2 : 1);
    context->second_status = execute_sql(txn, sql, &error);
    context->detail_code = error.detail_code;

    if (context->second_status == CIS_OK) {
        context->commit_status = cis_db_txn_commit(txn, &error);
        if (context->commit_status != CIS_OK) {
            context->failed = 1;
        }
    } else if (context->second_status != CIS_ERR_RETRYABLE ||
               context->detail_code != 1213U) {
        context->failed = 1;
    }

    cis_db_txn_destroy(txn);
    return NULL;
}

static int test_deadlock(cis_db_t *db)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *setup = NULL;
    cis_error_t error;
    pthread_barrier_t barrier;
    pthread_t threads[2];
    deadlock_worker_context_t workers[2];
    int retryable_count = 0;
    int committed_count = 0;
    size_t i;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &setup, &error) != CIS_OK ||
        execute_sql(setup,
            "CREATE TABLE IF NOT EXISTS cis_db_deadlock_test ("
            "id INT NOT NULL PRIMARY KEY, value INT NOT NULL"
            ") ENGINE=InnoDB", &error) != CIS_OK ||
        execute_sql(setup, "DELETE FROM cis_db_deadlock_test", &error) != CIS_OK ||
        execute_sql(setup,
            "INSERT INTO cis_db_deadlock_test (id, value) VALUES (1, 0), (2, 0)",
            &error) != CIS_OK ||
        cis_db_txn_commit(setup, &error) != CIS_OK) {
        fprintf(stderr, "deadlock test setup failed: %s (%u)\n",
                error.message_key, error.detail_code);
        goto cleanup;
    }
    cis_db_txn_destroy(setup);
    setup = NULL;

    if (pthread_barrier_init(&barrier, NULL, 2U) != 0) {
        fputs("deadlock barrier initialization failed\n", stderr);
        goto cleanup;
    }
    memset(workers, 0, sizeof(workers));
    for (i = 0U; i < 2U; ++i) {
        workers[i].db = db;
        workers[i].barrier = &barrier;
        workers[i].first_id = (int)i + 1;
        if (pthread_create(&threads[i], NULL, deadlock_worker, &workers[i]) != 0) {
            fputs("deadlock worker creation failed\n", stderr);
            /* Barrier participants are fixed; terminate rather than strand a worker. */
            exit(1);
        }
    }
    for (i = 0U; i < 2U; ++i) {
        (void)pthread_join(threads[i], NULL);
        if (workers[i].failed != 0) {
            fputs("deadlock worker failed\n", stderr);
            goto barrier_cleanup;
        }
        if (workers[i].second_status == CIS_ERR_RETRYABLE) {
            retryable_count++;
        } else if (workers[i].second_status == CIS_OK &&
                   workers[i].commit_status == CIS_OK) {
            committed_count++;
        }
    }
    if (retryable_count != 1 || committed_count != 1) {
        fprintf(stderr, "deadlock result mismatch: retryable=%d committed=%d\n",
                retryable_count, committed_count);
        goto barrier_cleanup;
    }
    result = 0;

barrier_cleanup:
    (void)pthread_barrier_destroy(&barrier);
cleanup:
    if (setup != NULL) {
        (void)cis_db_txn_rollback(setup, NULL);
        cis_db_txn_destroy(setup);
    }
    if (cis_db_txn_begin(db, &options, &setup, &error) == CIS_OK) {
        if (execute_sql(setup, "DROP TABLE IF EXISTS cis_db_deadlock_test",
                        &error) == CIS_OK) {
            (void)cis_db_txn_commit(setup, NULL);
        } else {
            (void)cis_db_txn_rollback(setup, NULL);
        }
        cis_db_txn_destroy(setup);
    }
    return result;
}

static int get_connection_id(cis_db_txn_t *txn, uint64_t *connection_id,
                              cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_db_fetch_result_t fetched;
    int result = 1;

    if (cis_db_stmt_prepare(txn, view_of("SELECT CONNECTION_ID()"),
                            &stmt, error) != CIS_OK ||
        cis_db_stmt_execute(stmt, error) != CIS_OK ||
        cis_db_stmt_fetch(stmt, &fetched, error) != CIS_OK ||
        fetched != CIS_DB_FETCH_ROW ||
        cis_db_stmt_column(stmt, 0U, &value, error) != CIS_OK) {
        goto cleanup;
    }
    if (value.type == CIS_DB_VALUE_U64) {
        *connection_id = value.as.u64;
    } else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 > 0) {
        *connection_id = (uint64_t)value.as.i64;
    } else {
        goto cleanup;
    }
    result = 0;
cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return result;
}

static int kill_connection(cis_db_t *db, uint64_t connection_id)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *killer = NULL;
    cis_error_t error;
    char sql[96];
    int result = 1;

    (void)snprintf(sql, sizeof(sql), "KILL CONNECTION %" PRIu64, connection_id);
    if (cis_db_txn_begin(db, &options, &killer, &error) != CIS_OK ||
        execute_sql(killer, sql, &error) != CIS_OK ||
        cis_db_txn_commit(killer, &error) != CIS_OK) {
        fprintf(stderr, "kill connection failed: %s (%u)\n",
                error.message_key, error.detail_code);
        goto cleanup;
    }
    result = 0;
cleanup:
    if (killer != NULL) {
        if (result != 0) (void)cis_db_txn_rollback(killer, NULL);
        cis_db_txn_destroy(killer);
    }
    return result;
}

static int test_connection_loss(cis_db_t *db)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *victim = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_error_t error;
    uint64_t connection_id = 0U;
    cis_status_t status;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &victim, &error) != CIS_OK ||
        get_connection_id(victim, &connection_id, &error) != 0 ||
        cis_db_stmt_prepare(victim, view_of("SELECT 1"), &stmt, &error) != CIS_OK ||
        kill_connection(db, connection_id) != 0) {
        fprintf(stderr, "statement disconnect setup failed: %s (%u)\n",
                error.message_key, error.detail_code);
        goto cleanup;
    }

    status = cis_db_stmt_execute(stmt, &error);
    if (status != CIS_ERR_DEPENDENCY_UNAVAILABLE ||
        (error.detail_code != 2006U && error.detail_code != 2013U &&
         error.detail_code != 2055U)) {
        fprintf(stderr, "statement disconnect mapping mismatch: status=%d detail=%u\n",
                (int)status, error.detail_code);
        goto cleanup;
    }
    cis_db_stmt_destroy(stmt);
    stmt = NULL;
    cis_db_txn_destroy(victim);
    victim = NULL;

    if (cis_db_txn_begin(db, &options, &victim, &error) != CIS_OK ||
        cis_db_txn_commit(victim, &error) != CIS_OK) {
        fprintf(stderr, "pool did not recover after statement disconnect: %s\n",
                error.message_key);
        goto cleanup;
    }
    cis_db_txn_destroy(victim);
    victim = NULL;

    if (cis_db_txn_begin(db, &options, &victim, &error) != CIS_OK ||
        get_connection_id(victim, &connection_id, &error) != 0 ||
        kill_connection(db, connection_id) != 0) {
        fprintf(stderr, "commit disconnect setup failed: %s (%u)\n",
                error.message_key, error.detail_code);
        goto cleanup;
    }
    status = cis_db_txn_commit(victim, &error);
    if (status != CIS_ERR_OUTCOME_UNKNOWN) {
        fprintf(stderr, "commit disconnect mapping mismatch: status=%d detail=%u\n",
                (int)status, error.detail_code);
        goto cleanup;
    }
    cis_db_txn_destroy(victim);
    victim = NULL;

    if (cis_db_txn_begin(db, &options, &victim, &error) != CIS_OK ||
        cis_db_txn_commit(victim, &error) != CIS_OK) {
        fprintf(stderr, "pool did not recover after unknown commit: %s\n",
                error.message_key);
        goto cleanup;
    }
    cis_db_txn_destroy(victim);
    victim = NULL;
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (victim != NULL) {
        (void)cis_db_txn_rollback(victim, NULL);
        cis_db_txn_destroy(victim);
    }
    return result;
}

static int test_lock_wait_timeout(cis_db_t *db)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *holder = NULL;
    cis_db_txn_t *waiter = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_error_t error;
    cis_status_t status;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &holder, &error) != CIS_OK ||
        execute_sql(holder,
            "CREATE TABLE IF NOT EXISTS cis_db_lock_test ("
            "id INT NOT NULL PRIMARY KEY, value INT NOT NULL"
            ") ENGINE=InnoDB", &error) != CIS_OK ||
        execute_sql(holder, "DELETE FROM cis_db_lock_test", &error) != CIS_OK ||
        execute_sql(holder,
            "INSERT INTO cis_db_lock_test (id, value) VALUES (1, 0)",
            &error) != CIS_OK ||
        cis_db_txn_commit(holder, &error) != CIS_OK) {
        fprintf(stderr, "lock test setup failed: %s (%u)\n",
                error.message_key, error.detail_code);
        goto cleanup;
    }
    cis_db_txn_destroy(holder);
    holder = NULL;

    if (cis_db_txn_begin(db, &options, &holder, &error) != CIS_OK ||
        execute_sql(holder,
            "UPDATE cis_db_lock_test SET value = 1 WHERE id = 1",
            &error) != CIS_OK) {
        fprintf(stderr, "lock holder setup failed: %s\n", error.message_key);
        goto cleanup;
    }

    if (cis_db_txn_begin(db, &options, &waiter, &error) != CIS_OK ||
        execute_sql(waiter, "SET SESSION innodb_lock_wait_timeout = 1",
                    &error) != CIS_OK ||
        cis_db_stmt_prepare(waiter,
            view_of("UPDATE cis_db_lock_test SET value = 2 WHERE id = 1"),
            &stmt, &error) != CIS_OK) {
        fprintf(stderr, "lock waiter setup failed: %s\n", error.message_key);
        goto cleanup;
    }

    status = cis_db_stmt_execute(stmt, &error);
    if (status != CIS_ERR_RETRYABLE || error.detail_code != 1205U) {
        fprintf(stderr, "lock timeout mapping mismatch: status=%d detail=%u key=%s\n",
                (int)status, error.detail_code, error.message_key);
        goto cleanup;
    }
    cis_db_stmt_destroy(stmt);
    stmt = NULL;

    if (cis_db_txn_commit(waiter, &error) != CIS_ERR_INVALID_STATE) {
        fputs("transaction remained active after lock timeout rollback\n", stderr);
        goto cleanup;
    }
    cis_db_txn_destroy(waiter);
    waiter = NULL;

    if (cis_db_txn_rollback(holder, &error) != CIS_OK) {
        fprintf(stderr, "lock holder rollback failed: %s\n", error.message_key);
        goto cleanup;
    }
    cis_db_txn_destroy(holder);
    holder = NULL;

    if (cis_db_txn_begin(db, &options, &holder, &error) != CIS_OK ||
        execute_sql(holder, "DROP TABLE cis_db_lock_test", &error) != CIS_OK ||
        cis_db_txn_commit(holder, &error) != CIS_OK) {
        fprintf(stderr, "lock test cleanup failed: %s\n", error.message_key);
        goto cleanup;
    }
    cis_db_txn_destroy(holder);
    holder = NULL;
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (waiter != NULL) {
        (void)cis_db_txn_rollback(waiter, NULL);
        cis_db_txn_destroy(waiter);
    }
    if (holder != NULL) {
        (void)cis_db_txn_rollback(holder, NULL);
        cis_db_txn_destroy(holder);
    }
    return result;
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
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_options_t read_only = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_error_t error;
    pthread_t threads[8];
    worker_context_t workers[8];
    size_t i;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("database integration environment is incomplete\n", stderr);
        return 1;
    }

    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 4U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        fprintf(stderr, "cis_db_open failed: %s (%u)\n",
                error.message_key, error.detail_code);
        return 1;
    }

    if (cis_db_txn_begin(db, &read_only, &txn, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        fprintf(stderr, "read-only transaction failed: %s\n", error.message_key);
        if (txn != NULL) {
            cis_db_txn_destroy(txn);
        }
        (void)cis_db_close(db, 3000U, NULL);
        cis_db_destroy(db);
        return 1;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    for (i = 0U; i < 8U; ++i) {
        workers[i].db = db;
        workers[i].failed = 0;
        if (pthread_create(&threads[i], NULL, transaction_worker, &workers[i]) != 0) {
            fputs("pthread_create failed\n", stderr);
            return 1;
        }
    }
    for (i = 0U; i < 8U; ++i) {
        (void)pthread_join(threads[i], NULL);
        if (workers[i].failed != 0) {
            fputs("concurrent transaction worker failed\n", stderr);
            return 1;
        }
    }

    if (test_lock_wait_timeout(db) != 0) {
        fputs("lock wait timeout integration failed\n", stderr);
        return 1;
    }

    if (test_deadlock(db) != 0) {
        fputs("deadlock integration failed\n", stderr);
        return 1;
    }

    if (test_connection_loss(db) != 0) {
        fputs("connection loss integration failed\n", stderr);
        return 1;
    }

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fprintf(stderr, "hold transaction begin failed: %s\n", error.message_key);
        return 1;
    }
    if (cis_db_close(db, 5U, &error) != CIS_ERR_TIMEOUT) {
        fputs("close should time out while a transaction is leased\n", stderr);
        return 1;
    }
    if (cis_db_txn_rollback(txn, &error) != CIS_OK) {
        fprintf(stderr, "rollback after close timeout failed: %s\n", error.message_key);
        return 1;
    }
    cis_db_txn_destroy(txn);

    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        fprintf(stderr, "final close failed: %s\n", error.message_key);
        return 1;
    }
    cis_db_destroy(db);

    puts("MariaDB connection pool and transaction integration: OK");
    return 0;
}
