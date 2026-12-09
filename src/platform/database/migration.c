/*
 * 中文模块说明：本文件负责迁移文件校验、版本检查和串行执行。
 * MariaDB DDL 不具备事务原子性，异常中断必须保留状态并拒绝盲目重放。
 */
#define _POSIX_C_SOURCE 200809L
#include "db_internal.h"
#include "certservers/platform/database/migration.h"
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <mariadb/errmsg.h>
#include <mariadb/mysql.h>
#define MIGRATION_MAX_BYTES (1024U * 1024U)
#define MIGRATION_LOCK_NAME "cis_schema_migration"

typedef struct {
    uint64_t version;
    char *name;
    char *sql;
    size_t sql_len;
    char checksum[65];
} migration_file_t;

static void migration_error(cis_error_t *error, cis_status_t status,
                            unsigned int detail, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    error->detail_code = detail;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static int has_sql_suffix(const char *name)
{
    size_t length = strlen(name);
    return length >= 4U && strcmp(name + length - 4U, ".sql") == 0;
}

static int valid_migration_name(const char *name, uint64_t *version)
{
    size_t length = strlen(name);
    size_t i;
    char digits[7];
    char *end = NULL;
    unsigned long long parsed;
    if (length < 12U || name[6] != '_' ||
        strcmp(name + length - 4U, ".sql") != 0) return 0;
    for (i = 0U; i < 6U; ++i) {
        if (name[i] < '0' || name[i] > '9') return 0;
        digits[i] = name[i];
    }
    digits[6] = '\0';
    for (i = 7U; i < length - 4U; ++i) {
        char ch = name[i];
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_')) return 0;
    }
    parsed = strtoull(digits, &end, 10);
    if (end == digits || *end != '\0' || parsed == 0ULL) return 0;
    *version = (uint64_t)parsed;
    return 1;
}

static int compare_migrations(const void *left, const void *right)
{
    const migration_file_t *a = (const migration_file_t *)left;
    const migration_file_t *b = (const migration_file_t *)right;
    if (a->version < b->version) return -1;
    if (a->version > b->version) return 1;
    return 0;
}

static void free_migrations(migration_file_t *files, size_t count)
{
    size_t i;
    for (i = 0U; i < count; ++i) {
        free(files[i].name);
        free(files[i].sql);
    }
    free(files);
}

static int read_migration_file(const char *directory, const char *name,
                               migration_file_t *out)
{
    size_t dir_len = strlen(directory);
    size_t name_len = strlen(name);
    size_t path_len;
    char *path;
    struct stat st;
    FILE *file;
    long file_size;
    size_t read_size;
    if (dir_len > SIZE_MAX - name_len - 2U) return 0;
    path_len = dir_len + name_len + 2U;
    path = (char *)malloc(path_len);
    if (path == NULL) return 0;
    (void)snprintf(path, path_len, "%s/%s", directory, name);
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 1 || (uint64_t)st.st_size > MIGRATION_MAX_BYTES) {
        free(path);
        return 0;
    }
    file = fopen(path, "rb");
    free(path);
    if (file == NULL) return 0;
    if (fseek(file, 0L, SEEK_END) != 0 ||
        (file_size = ftell(file)) < 1L ||
        (uint64_t)file_size > MIGRATION_MAX_BYTES ||
        fseek(file, 0L, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }

    out->sql = (char *)malloc((size_t)file_size + 1U);
    if (out->sql == NULL) {
        fclose(file);
        return 0;
    }
    read_size = fread(out->sql, 1U, (size_t)file_size, file);
    if (ferror(file) || read_size != (size_t)file_size) {
        fclose(file);
        free(out->sql);
        out->sql = NULL;
        return 0;
    }
    fclose(file);
    if (memchr(out->sql, '\0', read_size) != NULL) {
        free(out->sql);
        out->sql = NULL;
        return 0;
    }
    out->sql[read_size] = '\0';
    out->sql_len = read_size;
    out->name = strdup(name);
    if (out->name == NULL) {
        free(out->sql);
        out->sql = NULL;
        return 0;
    }
    return 1;
}

static cis_status_t scan_migrations(const char *directory,
                                    migration_file_t **out_files,
                                    size_t *out_count,
                                    cis_error_t *error)
{
    DIR *dir;
    struct dirent *entry;
    migration_file_t *files = NULL;
    size_t count = 0U;
    size_t capacity = 0U;
    size_t i;
    dir = opendir(directory);
    if (dir == NULL) {
        migration_error(error, CIS_ERR_INVALID_ARGUMENT, (unsigned int)errno,
                        "db.migration_directory_open_failed");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    while ((entry = readdir(dir)) != NULL) {
        migration_file_t item;
        uint64_t version;
        migration_file_t *grown;
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) continue;
        if (!has_sql_suffix(entry->d_name)) continue;
        memset(&item, 0, sizeof(item));
        if (!valid_migration_name(entry->d_name, &version)) {
            closedir(dir);
            free_migrations(files, count);
            migration_error(error, CIS_ERR_INVALID_ARGUMENT, 0U,
                            "db.migration_filename_invalid");
            return CIS_ERR_INVALID_ARGUMENT;
        }
        if (count == capacity) {
            size_t next = capacity == 0U ? 8U : capacity * 2U;
            if (next < capacity || next > SIZE_MAX / sizeof(*files)) {
                closedir(dir);
                free_migrations(files, count);
                migration_error(error, CIS_ERR_RESOURCE_EXHAUSTED, 0U,
                                "db.migration_too_many_files");
                return CIS_ERR_RESOURCE_EXHAUSTED;
            }
            grown = (migration_file_t *)realloc(files, next * sizeof(*files));
            if (grown == NULL) {
                closedir(dir);
                free_migrations(files, count);
                migration_error(error, CIS_ERR_RESOURCE_EXHAUSTED, 0U,
                                "db.migration_no_memory");
                return CIS_ERR_RESOURCE_EXHAUSTED;
            }
            files = grown;
            capacity = next;
        }
        item.version = version;
        if (!read_migration_file(directory, entry->d_name, &item)) {
            closedir(dir);
            free_migrations(files, count);
            migration_error(error, CIS_ERR_INVALID_ARGUMENT, 0U,
                            "db.migration_file_read_failed");
            return CIS_ERR_INVALID_ARGUMENT;
        }
        files[count++] = item;
    }
    closedir(dir);
    if (count == 0U) {
        free_migrations(files, count);
        migration_error(error, CIS_ERR_INVALID_STATE, 0U,
                        "db.migration_directory_empty");
        return CIS_ERR_INVALID_STATE;
    }
    qsort(files, count, sizeof(*files), compare_migrations);
    for (i = 0U; i < count; ++i) {
        if (files[i].version != (uint64_t)i + 1U) {
            free_migrations(files, count);
            migration_error(error, CIS_ERR_INVALID_STATE, 0U,
                            "db.migration_version_gap");
            return CIS_ERR_INVALID_STATE;
        }
    }
    *out_files = files;
    *out_count = count;
    return CIS_OK;
}

static cis_status_t calculate_checksum(MYSQL *mysql, migration_file_t *file,
                                       cis_error_t *error)
{
    MYSQL_STMT *stmt = NULL;
    MYSQL_BIND parameter;
    MYSQL_BIND result;
    unsigned long parameter_length = (unsigned long)file->sql_len;
    unsigned long result_length = 0UL;
    my_bool result_is_null = 0;
    my_bool result_error = 0;
    char checksum[65];
    int rc;
    unsigned int mysql_error = 0U;
    stmt = mysql_stmt_init(mysql);
    if (stmt == NULL) {
        mysql_error = mysql_errno(mysql);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, mysql_error,
                        "db.migration_checksum_init_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    if (mysql_stmt_prepare(stmt, "SELECT SHA2(?, 256)",
                           (unsigned long)(sizeof("SELECT SHA2(?, 256)") - 1U)) != 0) {
        mysql_error = mysql_stmt_errno(stmt);
        mysql_stmt_close(stmt);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, mysql_error,
                        "db.migration_checksum_prepare_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }

    memset(&parameter, 0, sizeof(parameter));
    parameter.buffer_type = MYSQL_TYPE_BLOB;
    parameter.buffer = file->sql;
    parameter.buffer_length = parameter_length;
    parameter.length = &parameter_length;
    if (mysql_stmt_bind_param(stmt, &parameter) != 0 ||
        mysql_stmt_execute(stmt) != 0) {
        mysql_error = mysql_stmt_errno(stmt);
        mysql_stmt_close(stmt);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, mysql_error,
                        "db.migration_checksum_execute_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }

    memset(&result, 0, sizeof(result));
    memset(checksum, 0, sizeof(checksum));
    result.buffer_type = MYSQL_TYPE_STRING;
    result.buffer = checksum;
    result.buffer_length = 64UL;
    result.length = &result_length;
    result.is_null = &result_is_null;
    result.error = &result_error;
    rc = mysql_stmt_bind_result(stmt, &result);
    if (rc == 0) rc = mysql_stmt_fetch(stmt);
    if (rc != 0 || result_is_null != 0 || result_error != 0 ||
        result_length != 64UL) {
        mysql_error = mysql_stmt_errno(stmt);
        mysql_stmt_close(stmt);
        migration_error(error, CIS_ERR_INTERNAL, mysql_error,
                        "db.migration_checksum_fetch_failed");
        return CIS_ERR_INTERNAL;
    }
    checksum[64] = '\0';
    memcpy(file->checksum, checksum, 65U);
    mysql_stmt_close(stmt);
    return CIS_OK;
}

/* 执行迁移 SQL 文件中的全部语句，并消费每条语句的结果集。 */
static cis_status_t execute_sql(MYSQL *mysql, const char *sql, size_t length,
                                my_ulonglong *affected_rows,
                                cis_error_t *error, const char *key)
{
    int next_result;
    if (mysql_real_query(mysql, sql, (unsigned long)length) != 0) {
        unsigned int n = mysql_errno(mysql);
        cis_status_t status = (n == 2006U || n == 2013U || n == 2055U)
            ? CIS_ERR_DEPENDENCY_UNAVAILABLE : CIS_ERR_INTERNAL;
        migration_error(error, status, n, key);
        return status;
    }
    if (affected_rows != NULL) *affected_rows = mysql_affected_rows(mysql);
    do {
        if (mysql_field_count(mysql) != 0U) {
            MYSQL_RES *result = mysql_store_result(mysql);
            if (result == NULL) {
                unsigned int n = mysql_errno(mysql);
                migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, n, key);
                return CIS_ERR_DEPENDENCY_UNAVAILABLE;
            }
            mysql_free_result(result);
        }
        next_result = mysql_next_result(mysql);
        if (next_result > 0) {
            unsigned int n = mysql_errno(mysql);
            cis_status_t status = (n == 2006U || n == 2013U || n == 2055U)
                ? CIS_ERR_DEPENDENCY_UNAVAILABLE : CIS_ERR_INTERNAL;
            migration_error(error, status, n, key);
            return status;
        }
    } while (next_result == 0);
    return CIS_OK;
}

static cis_status_t acquire_migration_lock(MYSQL *mysql, cis_error_t *error)
{
    MYSQL_RES *result;
    MYSQL_ROW row;
    if (mysql_query(mysql, "SELECT GET_LOCK('" MIGRATION_LOCK_NAME "', 30)") != 0) {
        unsigned int n = mysql_errno(mysql);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, n,
                        "db.migration_lock_query_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    result = mysql_store_result(mysql);
    if (result == NULL) {
        unsigned int n = mysql_errno(mysql);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, n,
                        "db.migration_lock_result_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    row = mysql_fetch_row(result);
    if (row == NULL || row[0] == NULL || strcmp(row[0], "1") != 0) {
        mysql_free_result(result);
        migration_error(error, CIS_ERR_TIMEOUT, 0U, "db.migration_lock_timeout");
        return CIS_ERR_TIMEOUT;
    }
    mysql_free_result(result);
    return CIS_OK;
}

static void release_migration_lock(MYSQL *mysql)
{
    if (mysql != NULL) {
        if (mysql_query(mysql, "SELECT RELEASE_LOCK('" MIGRATION_LOCK_NAME "')") == 0) {
            MYSQL_RES *result = mysql_store_result(mysql);
            if (result != NULL) mysql_free_result(result);
        }
    }
}

static cis_status_t create_migration_table(MYSQL *mysql, cis_error_t *error)
{
    static const char sql[] =
        "CREATE TABLE IF NOT EXISTS cis_schema_migrations ("
        "version BIGINT UNSIGNED NOT NULL PRIMARY KEY,"
        "name VARCHAR(255) NOT NULL,"
        "checksum CHAR(64) NOT NULL,"
        "state VARCHAR(16) NOT NULL,"
        "started_at DATETIME(6) NOT NULL,"
        "applied_at DATETIME(6) NULL"
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
    return execute_sql(mysql, sql, sizeof(sql) - 1U, NULL, error,
                       "db.migration_table_create_failed");
}

static cis_status_t verify_applied(MYSQL *mysql, migration_file_t *files,
                                   size_t file_count, size_t *applied_count,
                                   cis_error_t *error)
{
    MYSQL_RES *result;
    MYSQL_ROW row;
    size_t index = 0U;

    if (mysql_query(mysql,
        "SELECT version, name, checksum, state "
        "FROM cis_schema_migrations ORDER BY version") != 0) {
        unsigned int n = mysql_errno(mysql);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, n,
                        "db.migration_history_query_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    result = mysql_store_result(mysql);
    if (result == NULL) {
        unsigned int n = mysql_errno(mysql);
        migration_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, n,
                        "db.migration_history_read_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }

    while ((row = mysql_fetch_row(result)) != NULL) {
        uint64_t version;
        char *end = NULL;
        unsigned long long parsed;

        if (row[0] == NULL || row[1] == NULL || row[2] == NULL || row[3] == NULL) {
            mysql_free_result(result);
            migration_error(error, CIS_ERR_INTEGRITY, 0U,
                            "db.migration_history_invalid");
            return CIS_ERR_INTEGRITY;
        }
        parsed = strtoull(row[0], &end, 10);
        if (end == row[0] || *end != '\0') {
            mysql_free_result(result);
            migration_error(error, CIS_ERR_INTEGRITY, 0U,
                            "db.migration_history_version_invalid");
            return CIS_ERR_INTEGRITY;
        }
        version = (uint64_t)parsed;
        if (index >= file_count || version != files[index].version) {
            mysql_free_result(result);
            migration_error(error, CIS_ERR_INVALID_STATE, 0U,
                            "db.migration_history_version_mismatch");
            return CIS_ERR_INVALID_STATE;
        }
        if (strcmp(row[3], "APPLIED") != 0) {
            mysql_free_result(result);
            migration_error(error, CIS_ERR_INVALID_STATE, 0U,
                            "db.migration_interrupted_requires_recovery");
            return CIS_ERR_INVALID_STATE;
        }
        if (strcmp(row[1], files[index].name) != 0 ||
            strcmp(row[2], files[index].checksum) != 0) {
            mysql_free_result(result);
            migration_error(error, CIS_ERR_CONFLICT, 0U,
                            "db.migration_checksum_mismatch");
            return CIS_ERR_CONFLICT;
        }
        index++;
    }
    mysql_free_result(result);
    *applied_count = index;
    return CIS_OK;
}

static cis_status_t apply_migration(MYSQL *mysql, migration_file_t *file,
                                    cis_error_t *error)
{
    char insert_sql[512];
    char update_sql[256];
    int length;
    my_ulonglong affected_rows = 0U;
    cis_status_t status;

    length = snprintf(insert_sql, sizeof(insert_sql),
        "INSERT INTO cis_schema_migrations "
        "(version, name, checksum, state, started_at, applied_at) "
        "VALUES (%" PRIu64 ", '%s', '%s', 'RUNNING', UTC_TIMESTAMP(6), NULL)",
        file->version, file->name, file->checksum);
    if (length < 0 || (size_t)length >= sizeof(insert_sql)) {
        migration_error(error, CIS_ERR_RESOURCE_EXHAUSTED, 0U,
                        "db.migration_query_too_long");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    status = execute_sql(mysql, insert_sql, (size_t)length, NULL, error,
                         "db.migration_record_start_failed");
    if (status != CIS_OK) return status;

    status = execute_sql(mysql, file->sql, file->sql_len, NULL, error,
                         "db.migration_sql_failed");
    if (status != CIS_OK) return status;

    length = snprintf(update_sql, sizeof(update_sql),
        "UPDATE cis_schema_migrations "
        "SET state='APPLIED', applied_at=UTC_TIMESTAMP(6) "
        "WHERE version=%" PRIu64 " AND state='RUNNING'",
        file->version);
    if (length < 0 || (size_t)length >= sizeof(update_sql)) {
        migration_error(error, CIS_ERR_RESOURCE_EXHAUSTED, 0U,
                        "db.migration_query_too_long");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    status = execute_sql(mysql, update_sql, (size_t)length, &affected_rows, error,
                         "db.migration_record_complete_failed");
    if (status != CIS_OK) return status;
    if (affected_rows != 1U) {
        migration_error(error, CIS_ERR_INTEGRITY, 0U,
                        "db.migration_record_not_updated");
        return CIS_ERR_INTEGRITY;
    }
    return CIS_OK;
}

cis_status_t cis_db_migration_status(cis_db_t *db,
                                          uint64_t *out_schema_version,
                                          cis_error_t *out_error)
{
    MYSQL *mysql = NULL;
    MYSQL_RES *result = NULL;
    MYSQL_ROW row;
    unsigned int mysql_error = 0U;
    unsigned long long version_value;
    unsigned long long running_value;
    char *end = NULL;
    cis_status_t status;

    if (out_schema_version != NULL) *out_schema_version = 0U;
    if (db == NULL || out_schema_version == NULL) {
        migration_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U,
                        "db.migration_status_invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    status = cis_db_open_dedicated_session(db, &mysql, &mysql_error);
    if (status != CIS_OK) {
        migration_error(out_error, status, mysql_error,
                        "db.migration_status_connection_failed");
        return status;
    }

    if (mysql_query(mysql,
        "SELECT COUNT(*) FROM information_schema.tables "
        "WHERE table_schema=DATABASE() "
        "AND table_name='cis_schema_migrations'") != 0) {
        mysql_error = mysql_errno(mysql);
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        migration_error(out_error, status, mysql_error,
                        "db.migration_status_table_check_failed");
        goto cleanup;
    }
    result = mysql_store_result(mysql);
    if (result == NULL) {
        mysql_error = mysql_errno(mysql);
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        migration_error(out_error, status, mysql_error,
                        "db.migration_status_table_read_failed");
        goto cleanup;
    }
    row = mysql_fetch_row(result);
    if (row == NULL || row[0] == NULL) {
        mysql_free_result(result);
        result = NULL;
        status = CIS_ERR_INTEGRITY;
        migration_error(out_error, status, 0U,
                        "db.migration_status_table_result_invalid");
        goto cleanup;
    }
    if (strcmp(row[0], "0") == 0) {
        mysql_free_result(result);
        result = NULL;
        status = CIS_OK;
        migration_error(out_error, CIS_OK, 0U, "ok");
        goto cleanup;
    }
    mysql_free_result(result);
    result = NULL;

    if (mysql_query(mysql,
        "SELECT COALESCE(MAX(CASE WHEN state='APPLIED' THEN version ELSE 0 END),0), "
        "COALESCE(SUM(state='RUNNING'),0) FROM cis_schema_migrations") != 0) {
        mysql_error = mysql_errno(mysql);
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        migration_error(out_error, status, mysql_error,
                        "db.migration_status_query_failed");
        goto cleanup;
    }
    result = mysql_store_result(mysql);
    if (result == NULL) {
        mysql_error = mysql_errno(mysql);
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        migration_error(out_error, status, mysql_error,
                        "db.migration_status_read_failed");
        goto cleanup;
    }
    row = mysql_fetch_row(result);
    if (row == NULL || row[0] == NULL || row[1] == NULL) {
        status = CIS_ERR_INTEGRITY;
        migration_error(out_error, status, 0U,
                        "db.migration_status_result_invalid");
        goto cleanup;
    }

    errno = 0;
    version_value = strtoull(row[0], &end, 10);
    if (errno == ERANGE || end == row[0] || *end != '\0') {
        status = CIS_ERR_INTEGRITY;
        migration_error(out_error, status, 0U,
                        "db.migration_status_version_invalid");
        goto cleanup;
    }
    end = NULL;
    errno = 0;
    running_value = strtoull(row[1], &end, 10);
    if (errno == ERANGE || end == row[1] || *end != '\0') {
        status = CIS_ERR_INTEGRITY;
        migration_error(out_error, status, 0U,
                        "db.migration_status_running_invalid");
        goto cleanup;
    }

    *out_schema_version = (uint64_t)version_value;
    if (running_value != 0ULL) {
        status = CIS_ERR_INVALID_STATE;
        migration_error(out_error, status, 0U,
                        "db.migration_interrupted_requires_recovery");
    } else {
        status = CIS_OK;
        migration_error(out_error, CIS_OK, 0U, "ok");
    }

cleanup:
    if (result != NULL) mysql_free_result(result);
    cis_db_close_dedicated_session(db, mysql);
    return status;
}

cis_status_t cis_db_migrate(cis_db_t *db, cis_str_view_t migration_directory,
                            uint64_t *out_schema_version,
                            cis_error_t *out_error)
{
    migration_file_t *files = NULL;
    size_t file_count = 0U;
    size_t applied_count = 0U;
    size_t i;
    char *directory = NULL;
    MYSQL *mysql = NULL;
    unsigned int mysql_error = 0U;
    cis_status_t status;
    int lock_acquired = 0;

    if (out_schema_version != NULL) *out_schema_version = 0U;
    if (db == NULL || out_schema_version == NULL ||
        migration_directory.data == NULL || migration_directory.len == 0U ||
        migration_directory.len == SIZE_MAX ||
        memchr(migration_directory.data, '\0', migration_directory.len) != NULL) {
        migration_error(out_error, CIS_ERR_INVALID_ARGUMENT, 0U,
                        "db.migration_invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    directory = (char *)malloc(migration_directory.len + 1U);
    if (directory == NULL) {
        migration_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, 0U,
                        "db.migration_no_memory");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    memcpy(directory, migration_directory.data, migration_directory.len);
    directory[migration_directory.len] = '\0';

    status = scan_migrations(directory, &files, &file_count, out_error);
    free(directory);
    if (status != CIS_OK) return status;

    status = cis_db_open_dedicated_session(db, &mysql, &mysql_error);
    if (status != CIS_OK) {
        free_migrations(files, file_count);
        migration_error(out_error, status, mysql_error,
                        "db.migration_connection_failed");
        return status;
    }

    status = acquire_migration_lock(mysql, out_error);
    if (status != CIS_OK) goto cleanup;
    lock_acquired = 1;

    status = create_migration_table(mysql, out_error);
    if (status != CIS_OK) goto cleanup;

    for (i = 0U; i < file_count; ++i) {
        status = calculate_checksum(mysql, &files[i], out_error);
        if (status != CIS_OK) goto cleanup;
    }

    status = verify_applied(mysql, files, file_count, &applied_count, out_error);
    if (status != CIS_OK) goto cleanup;

    for (i = applied_count; i < file_count; ++i) {
        status = apply_migration(mysql, &files[i], out_error);
        if (status != CIS_OK) goto cleanup;
    }

    *out_schema_version = file_count == 0U ? 0U : files[file_count - 1U].version;
    migration_error(out_error, CIS_OK, 0U, "ok");

cleanup:
    if (lock_acquired != 0) release_migration_lock(mysql);
    cis_db_close_dedicated_session(db, mysql);
    free_migrations(files, file_count);
    return status;
}
