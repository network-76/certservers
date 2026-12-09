/**
 * @file cis_migrate.c
 * @brief CIS 数据库结构迁移与版本查询命令行工具。
 *
 * 本工具独立于 CIS 常驻服务运行，用于部署初始化或版本升级时执行
 * MariaDB 数据库迁移，也可通过 --status 查询当前数据库结构版本。
 * 数据库连接信息通过 CIS_DB_* 环境变量提供，迁移脚本目录通过
 * CIS_MIGRATIONS_DIR 环境变量或 --migrations 参数指定。
 */

#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/migration.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief 将以 NUL 结尾的字符串转换为数据库接口使用的字符串视图。
 * @param value 输入字符串，调用方保证非空且以 NUL 结尾。
 * @return 指向原字符串的只读视图，不复制或接管字符串内存。
 */
static cis_str_view_t view_of(const char *value)
{
    cis_str_view_t view;
    view.data = value;
    view.len = strlen(value);
    return view;
}

/**
 * @brief 输出迁移工具的命令行用法及必需环境变量。
 * @param program 当前程序名。
 */
static void usage(const char *program)
{
    fprintf(stderr,
        "Usage: %s [--status] [--migrations DIR]\n"
        "Required environment: CIS_DB_SOCKET, CIS_DB_NAME, "
        "CIS_DB_USER, CIS_DB_PASSWORD\n",
        program);
}

/**
 * @brief 输出数据库操作错误的结构化摘要。
 * @param operation 发生错误的操作名称。
 * @param error 数据库接口返回的错误；允许为空指针。
 * @return 固定返回非零值，便于直接作为工具失败结果。
 */
static int report_error(const char *operation, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            operation, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

/**
 * @brief 解析参数、连接 MariaDB，并查询或执行数据库结构迁移。
 * @param argc 命令行参数数量。
 * @param argv 命令行参数数组。
 * @return 0 表示成功；2 表示参数或必需配置错误；1 表示运行失败。
 */
int main(int argc, char **argv)
{
    const char *socket_path = getenv("CIS_DB_SOCKET");
    const char *database = getenv("CIS_DB_NAME");
    const char *username = getenv("CIS_DB_USER");
    const char *password = getenv("CIS_DB_PASSWORD");
    const char *migration_directory = getenv("CIS_MIGRATIONS_DIR");
    cis_db_config_t config;
    cis_db_t *db = NULL;
    cis_error_t error;
    uint64_t schema_version = 0U;
    int i;
    int status_only = 0;
    int result = 1;

    /* 解析查询模式和迁移脚本目录；未识别参数一律拒绝。 */
    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--status") == 0) {
            status_only = 1;
            continue;
        }
        if (strcmp(argv[i], "--migrations") == 0 && i + 1 < argc) {
            migration_directory = argv[++i];
            continue;
        }
        usage(argv[0]);
        return 2;
    }

    /* 迁移模式必须提供脚本目录；两种模式都必须提供数据库连接凭据。 */
    if (socket_path == NULL || database == NULL || username == NULL ||
        password == NULL || (status_only == 0 && migration_directory == NULL)) {
        usage(argv[0]);
        return 2;
    }

    /* 迁移工具使用单连接池，通过本机 MariaDB Unix Socket 访问数据库。 */
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 1U;
    config.connect_timeout_ms = 5000U;
    config.read_timeout_ms = 5000U;
    config.write_timeout_ms = 5000U;

    /* 打开数据库连接；连接失败时尚无可释放的数据库对象。 */
    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        return report_error("database open", &error);
    }
    /* --status 只读取已记录的结构版本，不执行任何迁移脚本。 */
    if (status_only != 0) {
        if (cis_db_migration_status(db, &schema_version, &error) != CIS_OK) {
            report_error("database migration status", &error);
            goto cleanup;
        }
        if (schema_version == 0U) {
            puts("Database schema has not been initialized.");
        } else {
            printf("Database schema version: %" PRIu64 "\n", schema_version);
        }
    } else {
        /* 默认模式按迁移目录中的脚本将数据库升级到最新结构版本。 */
        if (cis_db_migrate(db, view_of(migration_directory),
                           &schema_version, &error) != CIS_OK) {
            report_error("database migration", &error);
            goto cleanup;
        }
        printf("Database schema is up to date (version=%" PRIu64 ").\n",
               schema_version);
    }
    result = 0;

cleanup:
    /* 所有已成功打开数据库的路径统一在此关闭连接并释放对象。 */
    if (cis_db_close(db, 5000U, &error) != CIS_OK) {
        report_error("database close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    return result;
}
