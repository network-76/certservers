/*
 * 集成测试目的：验证应用层授权检查持有主体行锁直到业务事务结束。
 * 并发撤销必须等待当前受保护操作提交；撤销提交后旧句柄立即失效。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/application/authorization.h"
#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"
#include "principal_internal.h"

#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    cis_db_t *db;
    uint64_t principal_id;
    uint64_t role_id;
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    int started;
    int principal_lock_acquired;
    cis_status_t operation_status;
    cis_status_t finish_status;
    cis_error_t error;
} revoke_context_t;

/* 将固定测试文本转换为只读视图。 */
static cis_str_view_t test_view(const char *text)
{
    return (cis_str_view_t){text, strlen(text)};
}

/* 输出结构化测试错误并返回失败状态。 */
static int test_fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s\n", where,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

/* 绑定测试查询使用的无符号整数参数。 */
static cis_status_t test_bind_u64(cis_db_stmt_t *stmt, size_t index,
                                  uint64_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 查询主体当前授权版本，供测试创建可信句柄。 */
static cis_status_t read_authz_version(cis_db_txn_t *txn,
                                       uint64_t principal_id,
                                       uint64_t *out_version,
                                       cis_error_t *error)
{
    const char sql[] = "SELECT authz_version FROM cis_auth_principal WHERE id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = test_bind_u64(stmt, 0U, principal_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW)
        status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64)
        *out_version = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 &&
             value.as.i64 >= 0)
        *out_version = (uint64_t)value.as.i64;
    else if (status == CIS_OK)
        status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 查询内置操作员角色 ID，避免测试依赖自增 ID 的固定值。 */
static cis_status_t read_operator_role_id(cis_db_txn_t *txn,
                                          uint64_t *out_role_id,
                                          cis_error_t *error)
{
    const char sql[] =
        "SELECT id FROM cis_auth_role WHERE role_code='operator'";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW)
        status = CIS_ERR_NOT_FOUND;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK && value.type == CIS_DB_VALUE_U64)
        *out_role_id = value.as.u64;
    else if (status == CIS_OK && value.type == CIS_DB_VALUE_I64 &&
             value.as.i64 >= 0)
        *out_role_id = (uint64_t)value.as.i64;
    else if (status == CIS_OK)
        status = CIS_ERR_INTEGRITY;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 在撤销前直接尝试锁定主体行，用于证明授权事务确实持有该行锁。 */
static cis_status_t lock_principal_row(cis_db_txn_t *txn,
                                       uint64_t principal_id,
                                       cis_error_t *error)
{
    const char sql[] =
        "SELECT id FROM cis_auth_principal WHERE id=? FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status = cis_db_stmt_prepare(
        txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = test_bind_u64(stmt, 0U, principal_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW)
        status = CIS_ERR_NOT_FOUND;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 通知等待线程状态变化；调用方必须先持有 context->mutex。 */
static void signal_revoke_state(revoke_context_t *context)
{
    (void)pthread_cond_broadcast(&context->condition);
}

/* 并发撤销线程：先通知主线程已准备就绪，再执行会等待主体锁的撤销操作。 */
static void *revoke_role_thread(void *argument)
{
    revoke_context_t *context = (revoke_context_t *)argument;
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;

    context->operation_status = cis_db_txn_begin(
        context->db, &options, &txn, &context->error);
    (void)pthread_mutex_lock(&context->mutex);
    context->started = 1;
    (void)pthread_cond_signal(&context->condition);
    (void)pthread_mutex_unlock(&context->mutex);
    if (context->operation_status != CIS_OK) {
        context->finish_status = context->operation_status;
        return NULL;
    }
    context->operation_status = lock_principal_row(
        txn, context->principal_id, &context->error);
    if (context->operation_status == CIS_OK) {
        (void)pthread_mutex_lock(&context->mutex);
        context->principal_lock_acquired = 1;
        signal_revoke_state(context);
        (void)pthread_mutex_unlock(&context->mutex);
    } else {
        context->finish_status = cis_db_txn_rollback(txn, &context->error);
        cis_db_txn_destroy(txn);
        return NULL;
    }

    context->operation_status = cis_auth_repository_revoke_role(
        txn, context->principal_id, context->role_id, 2U,
        test_view("authz-app-net"), &context->error);
    if (context->operation_status == CIS_OK)
        context->finish_status = cis_db_txn_commit(txn, &context->error);
    else
        context->finish_status = cis_db_txn_rollback(txn, &context->error);
    cis_db_txn_destroy(txn);
    return NULL;
}

/* 清理本测试创建的主体、账号和角色分配。 */
static cis_status_t cleanup_fixture(cis_db_t *db, uint64_t principal_id,
                                    cis_error_t *error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    const char *sql[] = {
        "DELETE FROM cis_auth_principal_role WHERE principal_id=?",
        "DELETE FROM cis_admin_account WHERE principal_id=?",
        "DELETE FROM cis_auth_principal WHERE id=?"
    };
    size_t i;
    cis_status_t status = cis_db_txn_begin(db, &options, &txn, error);
    for (i = 0U; status == CIS_OK && i < sizeof(sql) / sizeof(sql[0]); ++i) {
        status = cis_db_stmt_prepare(txn,
            (cis_str_view_t){sql[i], strlen(sql[i])}, &stmt, error);
        if (status == CIS_OK)
            status = test_bind_u64(stmt, 0U, principal_id, error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
        if (stmt != NULL) {
            cis_db_stmt_destroy(stmt);
            stmt = NULL;
        }
    }
    if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
    else (void)cis_db_txn_rollback(txn, NULL);
    if (txn != NULL) cis_db_txn_destroy(txn);
    return status;
}

/* 验证事务锁定、并发撤销和旧句柄失效的完整授权应用流程。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_txn_options_t write_options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_options_t default_options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_options_t read_only_options = {1U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_auth_principal_input_t input = {
        CIS_AUTH_PRINCIPAL_LOCAL_ADMIN,
        {"local", 5U},
        {"authz-application-transaction-test", 34U},
        {"Authorization Transaction Test", 30U}
    };
    cis_authz_scope_t scope = {
        CIS_AUTH_SCOPE_AS_NETWORK, {"authz-app-net", 13U}
    };
    cis_auth_principal_t *principal = NULL;
    cis_auth_principal_t *fresh_principal = NULL;
    revoke_context_t revoke_context;
    pthread_t revoke_thread;
    uint64_t principal_id = 0U;
    uint64_t role_id = 0U;
    uint64_t version = 0U;
    uint8_t allowed = 0U;
    int thread_created = 0;
    int result = 1;

    memset(&revoke_context, 0, sizeof(revoke_context));
    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("authorization application integration environment incomplete\n",
              stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = test_view(socket_path);
    config.database = test_view(database);
    config.username = test_view(username);
    config.password = test_view(password);
    config.pool_min = 1U;
    config.pool_max = 4U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 5000U;
    config.write_timeout_ms = 5000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return test_fail("open database", &error);

    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK ||
        cis_auth_repository_create_principal(
            txn, &input, &principal_id, &error) != CIS_OK ||
        read_operator_role_id(txn, &role_id, &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(
            txn, principal_id, test_view("authz-application-admin"),
            test_view("$test-only-placeholder"), &error) != CIS_OK ||
        cis_auth_repository_assign_role(
            txn, principal_id, role_id, 2U,
            test_view("authz-app-net"), &error) != CIS_OK ||
        read_authz_version(txn, principal_id, &version, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        test_fail("create authorization fixture", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_auth_principal_create_internal(
            principal_id, version, &principal, &error) != CIS_OK) {
        test_fail("create trusted principal handle", &error);
        goto cleanup;
    }

    /* 默认隔离级别不能被误当作满足授权一致性的事务。 */
    if (cis_db_txn_begin(db, &default_options, &txn, &error) != CIS_OK) {
        test_fail("begin default isolation check", &error);
        goto cleanup;
    }
    allowed = 1U;
    if (cis_authz_check(txn, principal, test_view("certificate.issue"),
            test_view("certificate"), &scope, &allowed, &error) !=
            CIS_ERR_INVALID_STATE || allowed != 0U) {
        fputs("authorization accepted a transaction without READ COMMITTED\\n",
              stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;

    /* READ COMMITTED 只读事务同样不能持有业务授权锁。 */
    if (cis_db_txn_begin(db, &read_only_options, &txn, &error) != CIS_OK) {
        test_fail("begin read-only isolation check", &error);
        goto cleanup;
    }
    allowed = 1U;
    if (cis_authz_check(txn, principal, test_view("certificate.issue"),
            test_view("certificate"), &scope, &allowed, &error) !=
            CIS_ERR_INVALID_STATE || allowed != 0U) {
        fputs("authorization accepted a read-only transaction\\n", stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;

    /* 主事务通过统一授权检查后，继续执行受保护写操作但暂不提交。 */
    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK ||
        cis_authz_check(txn, principal, test_view("certificate.issue"),
            test_view("certificate"), &scope, &allowed, &error) != CIS_OK ||
        allowed != 1U) {
        test_fail("initial application authorization", &error);
        goto cleanup;
    }
    {
        const char sql[] =
            "UPDATE cis_auth_principal SET display_name='protected-operation-committed' "
            "WHERE id=?";
        cis_db_stmt_t *stmt = NULL;
        cis_status_t status = cis_db_stmt_prepare(
            txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, &error);
        if (status == CIS_OK)
            status = test_bind_u64(stmt, 0U, principal_id, &error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, &error);
        if (stmt != NULL) cis_db_stmt_destroy(stmt);
        if (status != CIS_OK) {
            test_fail("protected operation write", &error);
            goto cleanup;
        }
    }

    /* 并发撤销必须等主事务释放主体行锁后才能完成版本递增。 */
    revoke_context.db = db;
    revoke_context.principal_id = principal_id;
    revoke_context.role_id = role_id;
    if (pthread_mutex_init(&revoke_context.mutex, NULL) != 0) {
        fputs("initialize revoke mutex failed\n", stderr);
        goto cleanup;
    }
    if (pthread_cond_init(&revoke_context.condition, NULL) != 0) {
        fputs("initialize revoke condition failed\n", stderr);
        (void)pthread_mutex_destroy(&revoke_context.mutex);
        goto cleanup;
    }
    if (pthread_create(&revoke_thread, NULL, revoke_role_thread,
                       &revoke_context) != 0) {
        fputs("create revoke thread failed\n", stderr);
        (void)pthread_cond_destroy(&revoke_context.condition);
        (void)pthread_mutex_destroy(&revoke_context.mutex);
        goto cleanup;
    }
    thread_created = 1;
    (void)pthread_mutex_lock(&revoke_context.mutex);
    while (revoke_context.started == 0)
        (void)pthread_cond_wait(&revoke_context.condition,
                                &revoke_context.mutex);
    (void)pthread_mutex_unlock(&revoke_context.mutex);

    /* 若授权检查未持有主体锁，撤销线程会在此超时前成功取得锁，测试应失败。 */
    {
        struct timespec deadline;
        int wait_status = 0;
        if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
            fputs("read clock for lock wait failed\\n", stderr);
            goto cleanup;
        }
        deadline.tv_nsec += 300000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
        (void)pthread_mutex_lock(&revoke_context.mutex);
        while (revoke_context.principal_lock_acquired == 0 &&
               wait_status == 0)
            wait_status = pthread_cond_timedwait(
                &revoke_context.condition, &revoke_context.mutex, &deadline);
        if (revoke_context.principal_lock_acquired != 0) {
            (void)pthread_mutex_unlock(&revoke_context.mutex);
            fputs("authorization check did not retain the principal row lock\\n",
                  stderr);
            goto cleanup;
        }
        if (wait_status != ETIMEDOUT) {
            (void)pthread_mutex_unlock(&revoke_context.mutex);
            fputs("unexpected condition wait result during lock test\\n",
                  stderr);
            goto cleanup;
        }
        (void)pthread_mutex_unlock(&revoke_context.mutex);
    }

    if (cis_db_txn_commit(txn, &error) != CIS_OK) {
        test_fail("commit protected operation", &error);
        cis_db_txn_destroy(txn);
        txn = NULL;
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;
    (void)pthread_join(revoke_thread, NULL);
    thread_created = 0;
    (void)pthread_cond_destroy(&revoke_context.condition);
    (void)pthread_mutex_destroy(&revoke_context.mutex);
    if (revoke_context.operation_status != CIS_OK ||
        revoke_context.finish_status != CIS_OK) {
        test_fail("concurrent role revoke", &revoke_context.error);
        goto cleanup;
    }

    /* 撤销提交后，旧版本句柄必须在任何业务查询前被拒绝。 */
    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK) {
        test_fail("begin stale handle check", &error);
        goto cleanup;
    }
    allowed = 1U;
    if (cis_authz_check(txn, principal, test_view("certificate.issue"),
            test_view("certificate"), &scope, &allowed, &error) !=
            CIS_ERR_INVALID_STATE || allowed != 0U) {
        fputs("stale principal handle was not rejected\n", stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;

    /* 新版本句柄仍然有效，但已撤销的权限必须明确拒绝。 */
    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK ||
        read_authz_version(txn, principal_id, &version, &error) != CIS_OK ||
        cis_auth_principal_create_internal(
            principal_id, version, &fresh_principal, &error) != CIS_OK) {
        test_fail("create fresh principal handle", &error);
        goto cleanup;
    }
    allowed = 1U;
    if (cis_authz_check(txn, fresh_principal, test_view("certificate.issue"),
            test_view("certificate"), &scope, &allowed, &error) != CIS_OK ||
        allowed != 0U) {
        fputs("revoked permission was still granted to fresh handle\n", stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;
    result = 0;

cleanup:
    /* 先释放主事务持有的主体锁，再等待撤销线程，避免错误路径死锁。 */
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (thread_created != 0) {
        (void)pthread_join(revoke_thread, NULL);
        (void)pthread_cond_destroy(&revoke_context.condition);
        (void)pthread_mutex_destroy(&revoke_context.mutex);
    }
    cis_auth_principal_release(principal);
    cis_auth_principal_release(fresh_principal);
    if (principal_id != 0U &&
        cleanup_fixture(db, principal_id, &error) != CIS_OK) {
        test_fail("cleanup fixture", &error);
        result = 1;
    }
    if (cis_db_close(db, 5000U, &error) != CIS_OK) {
        test_fail("close database", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0)
        puts("Authorization application transaction integration: OK");
    return result;
}
