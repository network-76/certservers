#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/migration.h"
#include "certservers/db/statement.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>

/*
 * 将以 NUL 结尾的测试字符串转换为数据库接口使用的只读字符串视图。
 */
static cis_str_view_t view_of(const char *value)
{
    cis_str_view_t view;
    view.data = value;
    view.len = strlen(value);
    return view;
}

/*
 * 输出集成测试失败位置和结构化数据库错误，便于定位失败阶段。
 */
static int fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            where, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

typedef struct {
    cis_db_t *db;
    const char *directory;
    pthread_barrier_t *barrier;
    uint64_t version;
    cis_status_t status;
    cis_error_t error;
} migration_worker_context_t;

/*
 * 并发迁移测试工作线程：同步起跑并执行指定迁移目录。
 */
static void *migration_worker(void *argument)
{
    migration_worker_context_t *context = (migration_worker_context_t *)argument;
    int barrier_status = pthread_barrier_wait(context->barrier);
    if (barrier_status != 0 && barrier_status != PTHREAD_BARRIER_SERIAL_THREAD) {
        context->status = CIS_ERR_INTERNAL;
        return NULL;
    }
    context->status = cis_db_migrate(context->db, view_of(context->directory),
                                     &context->version, &context->error);
    return NULL;
}

/*
 * 在测试事务中执行一条 SQL，并确保语句对象在返回前释放。
 */
static cis_status_t execute_sql(cis_db_txn_t *txn, const char *sql,
                                cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status = cis_db_stmt_prepare(txn, view_of(sql), &stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/*
 * 将测试迁移记录切换到指定状态，用于模拟迁移中断及恢复检查。
 */
static int set_migration_state(cis_db_t *db, const char *state,
                               cis_error_t *error)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    char sql[160];
    int result = 1;

    (void)snprintf(sql, sizeof(sql),
        "UPDATE cis_schema_migrations SET state='%s' WHERE version=1", state);
    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        execute_sql(txn, sql, error) != CIS_OK ||
        cis_db_txn_commit(txn, error) != CIS_OK) {
        goto cleanup;
    }
    result = 0;
cleanup:
    if (txn != NULL) {
        if (result != 0) (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    return result;
}

/*
 * 修改已应用迁移文件的内容，验证校验和不一致时迁移器拒绝继续。
 */
static int test_checksum_mismatch(cis_db_t *db, cis_error_t *error)
{
    char directory_template[] = "/tmp/cis-migration-modified-XXXXXX";
    char file_path[512];
    char *directory = mkdtemp(directory_template);
    FILE *file;
    cis_status_t status;
    int result = 1;

    if (directory == NULL) return 1;
    if (snprintf(file_path, sizeof(file_path),
                 "%s/000001_create_migration_probe.sql", directory) < 0) {
        (void)rmdir(directory);
        return 1;
    }
    file = fopen(file_path, "wb");
    if (file == NULL) {
        (void)rmdir(directory);
        return 1;
    }
    if (fputs("CREATE TABLE cis_migration_probe (id BIGINT UNSIGNED NOT NULL PRIMARY KEY) ENGINE=InnoDB;\n-- changed checksum\n", file) < 0) {
        (void)fclose(file);
        (void)unlink(file_path);
        (void)rmdir(directory);
        return 1;
    }
    if (fclose(file) != 0) {
        (void)unlink(file_path);
        (void)rmdir(directory);
        return 1;
    }

    status = cis_db_migrate(db, view_of(directory), &(uint64_t){0U}, error);
    if (status == CIS_ERR_CONFLICT) result = 0;
    (void)unlink(file_path);
    (void)rmdir(directory);
    return result;
}

/*
 * 清理迁移夹具创建的表，为正式迁移集验证准备空数据库。
 */
static int reset_fixture_schema(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        execute_sql(txn, "DROP TABLE IF EXISTS cis_migration_probe", error) != CIS_OK ||
        execute_sql(txn, "DROP TABLE IF EXISTS cis_migration_lock_probe", error) != CIS_OK ||
        execute_sql(txn, "DROP TABLE IF EXISTS cis_schema_migrations", error) != CIS_OK ||
        cis_db_txn_commit(txn, error) != CIS_OK) {
        goto cleanup;
    }
    result = 0;
cleanup:
    if (txn != NULL) {
        if (result != 0) (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    return result;
}

/*
 * 验证正式迁移集创建的网络授权、审计及权限模型业务表全部存在。
 */
static int verify_production_tables(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    uint64_t count = 0U;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        cis_db_stmt_prepare(txn,
            view_of("SELECT COUNT(*) FROM information_schema.tables "
                    "WHERE table_schema=DATABASE() AND table_name IN "
                    "('cis_directory_source','cis_directory_group_ref',"
                    "'cis_as_network','cis_network_group_authorization','cis_audit_event',"
                    "'cis_auth_principal','cis_admin_account','cis_auth_role',"
                    "'cis_auth_permission','cis_auth_role_permission',"
                    "'cis_auth_principal_role','cis_auth_session','cis_issuer_instance','cis_issuer_profile','cis_issuer_profile_version','cis_issuer_profile_key_binding','cis_certificate')"),
            &stmt, error) != CIS_OK ||
        cis_db_stmt_execute(stmt, error) != CIS_OK ||
        cis_db_stmt_fetch(stmt, &fetched, error) != CIS_OK ||
        fetched != CIS_DB_FETCH_ROW ||
        cis_db_stmt_column(stmt, 0U, &value, error) != CIS_OK) {
        goto cleanup;
    }
    if (value.type == CIS_DB_VALUE_U64) count = value.as.u64;
    else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        count = (uint64_t)value.as.i64;
    if (count != 17U) {
        fprintf(stderr, "production schema table count mismatch: %llu\n",
                (unsigned long long)count);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (result == 0) {
            if (cis_db_txn_commit(txn, error) != CIS_OK) result = 1;
        } else {
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
    }
    return result;
}

/*
 * 验证迁移探针表已创建且初始为空，确认迁移 SQL 实际生效。
 */
static int verify_probe_table(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    uint64_t count = UINT64_MAX;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        cis_db_stmt_prepare(txn, view_of("SELECT COUNT(*) FROM cis_migration_probe"),
                            &stmt, error) != CIS_OK ||
        cis_db_stmt_execute(stmt, error) != CIS_OK ||
        cis_db_stmt_fetch(stmt, &fetched, error) != CIS_OK ||
        fetched != CIS_DB_FETCH_ROW ||
        cis_db_stmt_column(stmt, 0U, &value, error) != CIS_OK) {
        goto cleanup;
    }
    if (value.type == CIS_DB_VALUE_U64) {
        count = value.as.u64;
    } else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        count = (uint64_t)value.as.i64;
    } else {
        goto cleanup;
    }
    if (count != 0U) goto cleanup;
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (result == 0) {
            if (cis_db_txn_commit(txn, error) != CIS_OK) result = 1;
        } else {
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
    }
    return result;
}

/*
 * 校验权限模型迁移初始化了三个内置角色和权限点映射，且没有创建默认账号。
 */
static int verify_authz_seed_data(cis_db_t *db, cis_error_t *error)
{
    cis_db_txn_options_t options = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_txn_t *txn = NULL;
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    uint64_t counts[7] = {0U};
    size_t index;
    int result = 1;

    if (cis_db_txn_begin(db, &options, &txn, error) != CIS_OK ||
        cis_db_stmt_prepare(txn,
            view_of("SELECT "
                    "(SELECT COUNT(*) FROM cis_auth_role),"
                    "(SELECT COUNT(*) FROM cis_auth_permission),"
                    "(SELECT COUNT(*) FROM cis_auth_role_permission),"
                    "(SELECT COUNT(*) FROM cis_auth_principal),"
                    "(SELECT COUNT(*) FROM cis_admin_account),"
                    "(SELECT COUNT(*) FROM cis_auth_role_permission rp "
                    " JOIN cis_auth_role r ON r.id=rp.role_id "
                    " WHERE r.role_code='operator'),"
                    "(SELECT COUNT(*) FROM cis_auth_role_permission rp "
                    " JOIN cis_auth_role r ON r.id=rp.role_id "
                    " WHERE r.role_code='auditor')"),
            &stmt, error) != CIS_OK ||
        cis_db_stmt_execute(stmt, error) != CIS_OK ||
        cis_db_stmt_fetch(stmt, &fetched, error) != CIS_OK ||
        fetched != CIS_DB_FETCH_ROW) {
        goto cleanup;
    }

    for (index = 0U; index < 7U; ++index) {
        if (cis_db_stmt_column(stmt, index, &value, error) != CIS_OK) {
            goto cleanup;
        }
        if (value.type == CIS_DB_VALUE_U64) {
            counts[index] = value.as.u64;
        } else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
            counts[index] = (uint64_t)value.as.i64;
        } else {
            goto cleanup;
        }
    }

    if (counts[0] != 3U || counts[1] != 11U || counts[2] != 14U ||
        counts[3] != 0U || counts[4] != 0U ||
        counts[5] != 2U || counts[6] != 1U) {
        fputs("authorization seed data mismatch\n", stderr);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (txn != NULL) {
        if (result == 0) {
            if (cis_db_txn_commit(txn, error) != CIS_OK) result = 1;
        } else {
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
    }
    return result;
}

/*
 * 运行数据库迁移集成测试，覆盖并发执行、重复执行、中断状态、校验和及正式结构迁移。
 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    const char *migration_directory = getenv("CIS_TEST_MIGRATIONS_DIR");
    const char *production_migration_directory = getenv("CIS_TEST_PRODUCTION_MIGRATIONS_DIR");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    uint64_t version = 0U;
    pthread_barrier_t barrier;
    pthread_t migration_threads[2];
    migration_worker_context_t migration_workers[2];
    size_t worker_index;
    int result = 1;

    if (socket_path == NULL || database == NULL || username == NULL ||
        password == NULL || migration_directory == NULL ||
        production_migration_directory == NULL) {
        fputs("database migration integration environment is incomplete\n", stderr);
        return 2;
    }

    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        return fail("open", &error);
    }
    if (pthread_barrier_init(&barrier, NULL, 2U) != 0) {
        fputs("migration barrier initialization failed\n", stderr);
        goto cleanup;
    }
    memset(migration_workers, 0, sizeof(migration_workers));
    for (worker_index = 0U; worker_index < 2U; ++worker_index) {
        migration_workers[worker_index].db = db;
        migration_workers[worker_index].directory = migration_directory;
        migration_workers[worker_index].barrier = &barrier;
        if (pthread_create(&migration_threads[worker_index], NULL,
                           migration_worker, &migration_workers[worker_index]) != 0) {
            fputs("migration worker creation failed\n", stderr);
            exit(1);
        }
    }
    for (worker_index = 0U; worker_index < 2U; ++worker_index) {
        (void)pthread_join(migration_threads[worker_index], NULL);
    }
    for (worker_index = 0U; worker_index < 2U; ++worker_index) {
        if (migration_workers[worker_index].status != CIS_OK ||
            migration_workers[worker_index].version != 2U) {
            fail("concurrent first migration", &migration_workers[worker_index].error);
            (void)pthread_barrier_destroy(&barrier);
            goto cleanup;
        }
    }
    (void)pthread_barrier_destroy(&barrier);

    if (cis_db_migration_status(db, &version, &error) != CIS_OK ||
        version != 2U) {
        fail("migration status", &error);
        goto cleanup;
    }

    version = 0U;
    if (cis_db_migrate(db, view_of(migration_directory), &version, &error) != CIS_OK ||
        version != 2U) {
        fail("repeat migration", &error);
        goto cleanup;
    }
    if (set_migration_state(db, "RUNNING", &error) != 0) {
        fail("set interrupted migration state", &error);
        goto cleanup;
    }
    if (cis_db_migrate(db, view_of(migration_directory), &version, &error) !=
        CIS_ERR_INVALID_STATE) {
        fputs("RUNNING migration was not rejected\n", stderr);
        goto cleanup;
    }
    if (cis_db_migration_status(db, &version, &error) != CIS_ERR_INVALID_STATE) {
        fputs("status did not report interrupted migration\n", stderr);
        goto cleanup;
    }
    if (set_migration_state(db, "APPLIED", &error) != 0) {
        fail("restore applied migration state", &error);
        goto cleanup;
    }
    if (test_checksum_mismatch(db, &error) != 0) {
        fail("checksum mismatch detection", &error);
        goto cleanup;
    }
    if (verify_probe_table(db, &error) != 0) {
        fail("verify migrated table", &error);
        goto cleanup;
    }
    if (reset_fixture_schema(db, &error) != 0) {
        fail("reset fixture schema", &error);
        goto cleanup;
    }
    version = 0U;
    if (cis_db_migrate(db, view_of(production_migration_directory),
                       &version, &error) != CIS_OK || version != 17U) {
        fail("apply production schema", &error);
        goto cleanup;
    }
    if (cis_db_migration_status(db, &version, &error) != CIS_OK ||
        version != 17U || verify_production_tables(db, &error) != 0 ||
        verify_authz_seed_data(db, &error) != 0) {
        fail("verify production schema", &error);
        goto cleanup;
    }
    result = 0;

cleanup:
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("MariaDB schema migration integration: OK");
    return result;
}
