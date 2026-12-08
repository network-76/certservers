/*
 * 并发集成测试目的：两个事务同时撤销各自的全局管理员角色时，
 * 必须最多只有一个撤销成功，另一个必须在角色行锁释放后重新统计并拒绝。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    cis_db_t *db;
    pthread_barrier_t *barrier;
    uint64_t principal_id;
    uint64_t role_id;
    cis_status_t operation_status;
    cis_status_t finish_status;
} revoke_thread_t;

static cis_str_view_t concurrency_view(const char *s)
{
    return (cis_str_view_t){s, strlen(s)};
}

static int concurrency_error(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

static cis_status_t concurrency_exec(cis_db_txn_t *txn, const char *sql,
                                      const uint64_t *ids, size_t count,
                                      cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_stmt_prepare(
        txn, concurrency_view(sql), &stmt, error);
    size_t i;
    for (i = 0U; status == CIS_OK && i < count; ++i) {
        cis_db_value_t value;
        memset(&value, 0, sizeof(value));
        value.type = CIS_DB_VALUE_U64;
        value.as.u64 = ids[i];
        status = cis_db_stmt_bind(stmt, i, &value, error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

static void *revoke_admin_thread(void *opaque)
{
    revoke_thread_t *arg = (revoke_thread_t *)opaque;
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_str_view_t global_scope = {"", 0U};
    int barrier_status;
    arg->operation_status = CIS_ERR_INTERNAL;
    arg->finish_status = CIS_ERR_INTERNAL;

    if (cis_db_txn_begin(arg->db, &options, &txn, &error) != CIS_OK) {
        arg->operation_status = error.code;
        return NULL;
    }
    barrier_status = pthread_barrier_wait(arg->barrier);
    if (barrier_status != 0 && barrier_status != PTHREAD_BARRIER_SERIAL_THREAD) {
        arg->operation_status = CIS_ERR_INTERNAL;
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
        return NULL;
    }
    arg->operation_status = cis_auth_repository_revoke_role(
        txn, arg->principal_id, arg->role_id, 1U, global_scope, &error);
    if (arg->operation_status == CIS_OK)
        arg->finish_status = cis_db_txn_commit(txn, &error);
    else
        arg->finish_status = cis_db_txn_rollback(txn, &error);
    cis_db_txn_destroy(txn);
    return NULL;
}

static cis_status_t concurrency_role_id(cis_db_txn_t *txn, uint64_t *out_id,
                                        cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        concurrency_view("SELECT id FROM cis_auth_role WHERE role_code='administrator'"),
        &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK) {
        if (value.type == CIS_DB_VALUE_U64) *out_id = value.as.u64;
        else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
            *out_id = (uint64_t)value.as.i64;
        else status = CIS_ERR_INTEGRITY;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_txn_options_t options = {0U};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_auth_principal_input_t first = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN, {"local", 5U},
        {"auth-concurrent-admin-one", 25U}, {"Concurrent Admin One", 20U}
    };
    cis_auth_principal_input_t second = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN, {"local", 5U},
        {"auth-concurrent-admin-two", 25U}, {"Concurrent Admin Two", 20U}
    };
    uint64_t ids[2] = {0U, 0U};
    uint64_t role_id = 0U;
    pthread_barrier_t barrier;
    pthread_t threads[2];
    revoke_thread_t args[2];
    int created = 0;
    int result = 1;
    cis_str_view_t global_scope = {"", 0U};

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("auth concurrency test environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = concurrency_view(socket_path);
    config.database = concurrency_view(database);
    config.username = concurrency_view(username);
    config.password = concurrency_view(password);
    config.pool_min = 2U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return concurrency_error("open", &error);

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_repository_create_principal(txn, &first, &ids[0], &error) != CIS_OK ||
        cis_auth_repository_create_principal(txn, &second, &ids[1], &error) != CIS_OK ||
        concurrency_role_id(txn, &role_id, &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(txn, ids[0],
            concurrency_view("auth-concurrent-one"),
            concurrency_view("$test-only-placeholder"), &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(txn, ids[1],
            concurrency_view("auth-concurrent-two"),
            concurrency_view("$test-only-placeholder"), &error) != CIS_OK ||
        cis_auth_repository_assign_role(txn, ids[0], role_id, 1U,
            global_scope, &error) != CIS_OK ||
        cis_auth_repository_assign_role(txn, ids[1], role_id, 1U,
            global_scope, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        concurrency_error("create concurrent administrator fixtures", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (pthread_barrier_init(&barrier, NULL, 2U) != 0) {
        fputs("pthread barrier initialization failed\n", stderr);
        goto cleanup;
    }
    args[0] = (revoke_thread_t){db, &barrier, ids[0], role_id,
                               CIS_ERR_INTERNAL, CIS_ERR_INTERNAL};
    args[1] = (revoke_thread_t){db, &barrier, ids[1], role_id,
                               CIS_ERR_INTERNAL, CIS_ERR_INTERNAL};
    if (pthread_create(&threads[0], NULL, revoke_admin_thread, &args[0]) != 0) {
        fputs("first revoke thread creation failed\n", stderr);
        (void)pthread_barrier_destroy(&barrier);
        goto cleanup;
    }
    created = 1;
    if (pthread_create(&threads[1], NULL, revoke_admin_thread, &args[1]) != 0) {
        fputs("second revoke thread creation failed\n", stderr);
        (void)pthread_cancel(threads[0]);
        (void)pthread_join(threads[0], NULL);
        (void)pthread_barrier_destroy(&barrier);
        goto cleanup;
    }
    created = 2;
    (void)pthread_join(threads[0], NULL);
    (void)pthread_join(threads[1], NULL);
    (void)pthread_barrier_destroy(&barrier);

    if (!((args[0].operation_status == CIS_OK &&
           args[0].finish_status == CIS_OK &&
           args[1].operation_status == CIS_ERR_INVALID_STATE) ||
          (args[1].operation_status == CIS_OK &&
           args[1].finish_status == CIS_OK &&
           args[0].operation_status == CIS_ERR_INVALID_STATE))) {
        fprintf(stderr, "concurrent revoke outcomes invalid: (%d,%d), (%d,%d)\n",
                (int)args[0].operation_status, (int)args[0].finish_status,
                (int)args[1].operation_status, (int)args[1].finish_status);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (created == 0 && ids[0] != 0U) {
        /* Setup failed before worker launch; cleanup below still removes committed fixtures. */
    }
    if (ids[0] != 0U && ids[1] != 0U &&
        cis_db_txn_begin(db, &options, &txn, &error) == CIS_OK) {
        if (concurrency_exec(txn,
            "DELETE FROM cis_auth_principal_role WHERE principal_id IN (?,?)",
            ids, 2U, &error) != CIS_OK ||
            concurrency_exec(txn,
            "DELETE FROM cis_admin_account WHERE principal_id IN (?,?)",
            ids, 2U, &error) != CIS_OK ||
            concurrency_exec(txn,
            "DELETE FROM cis_auth_principal WHERE id IN (?,?)",
            ids, 2U, &error) != CIS_OK ||
            cis_db_txn_commit(txn, &error) != CIS_OK) {
            concurrency_error("cleanup fixtures", &error);
            result = 1;
        }
        cis_db_txn_destroy(txn);
        txn = NULL;
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        concurrency_error("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Last administrator concurrency integration: OK");
    return result;
}
