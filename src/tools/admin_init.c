/*
 * 中文模块说明：首次管理员交互式初始化命令。
 * 仅允许 root 在本机终端执行；密码通过关闭回显的终端输入，不接受命令行密码参数。
 * 数据库连接密码从配置指定的 root 管理秘密文件读取，初始化成功后立即清理内存副本。
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "certservers/application/admin_bootstrap.h"
#include "certservers/config/config.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/platform/database/db.h"

#include <openssl/crypto.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

#define ADMIN_INIT_SECRET_MAX 4096U
#define ADMIN_INIT_PASSWORD_MAX 1024U
#define ADMIN_INIT_CONFIG_DEFAULT "/etc/cis/cis.conf"

/* 从受保护文件读取数据库密码，并拒绝符号链接、非普通文件及可被其他用户修改的文件。 */
static int admin_init_read_secret(const char *path, char *buffer, size_t capacity)
{
    struct stat st;
    int fd;
    ssize_t count;
    size_t length;
    if (path == NULL || buffer == NULL || capacity < 2U) return 0;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 || st.st_uid != 0) {
        close(fd);
        return 0;
    }
    count = read(fd, buffer, capacity - 1U);
    if (count < 0 || (size_t)count == capacity - 1U) {
        close(fd);
        OPENSSL_cleanse(buffer, capacity);
        return 0;
    }
    close(fd);
    length = (size_t)count;
    while (length > 0U && (buffer[length - 1U] == '\n' || buffer[length - 1U] == '\r'))
        --length;
    if (length == 0U || memchr(buffer, '\0', length) != NULL) {
        OPENSSL_cleanse(buffer, capacity);
        return 0;
    }
    buffer[length] = '\0';
    return 1;
}

/* 从当前终端读取密码并关闭回显；不支持非交互式输入，避免密码进入命令行参数。 */
static int admin_init_read_password(const char *prompt, char *output, size_t capacity)
{
    struct termios old_state, hidden_state;
    size_t length = 0U;
    int ch;
    if (output == NULL || capacity < 2U || !isatty(STDIN_FILENO) ||
        tcgetattr(STDIN_FILENO, &old_state) != 0) return 0;
    (void)fprintf(stderr, "%s", prompt);
    (void)fflush(stderr);
    hidden_state = old_state;
    hidden_state.c_lflag &= (tcflag_t)~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden_state) != 0) return 0;
    while ((ch = getchar()) != EOF && ch != '\n' && ch != '\r') {
        if (ch == 127 || ch == 8) {
            if (length > 0U) --length;
            continue;
        }
        if (ch < 0x20 || ch > 0x7e || length + 1U >= capacity) {
            (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_state);
            OPENSSL_cleanse(output, capacity);
            (void)fputc('\n', stderr);
            return 0;
        }
        output[length++] = (char)ch;
    }
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_state);
    (void)fputc('\n', stderr);
    if (ch == EOF || length == 0U) {
        OPENSSL_cleanse(output, capacity);
        return 0;
    }
    output[length] = '\0';
    return 1;
}

/* 读取必需配置项；缺失时拒绝继续初始化。 */
static const char *admin_init_required(const cis_config_t *config,
                                       const char *section, const char *key)
{
    const char *value = cis_config_get(config, section, key);
    return value != NULL && value[0] != '\0' ? value : NULL;
}

/* 解析 TCP 端口并拒绝零值、溢出及非数字字符。 */
static int admin_init_parse_port(const char *value, uint16_t *out_port)
{
    char *end = NULL;
    unsigned long parsed;
    if (value == NULL || out_port == NULL || value[0] == '\0') return 0;
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed == 0UL || parsed > 65535UL)
        return 0;
    *out_port = (uint16_t)parsed;
    return 1;
}

/* 打开 CIS 数据库连接池，密码仅在 cis_db_open 调用期间借用。 */
static cis_status_t admin_init_open_database(
    const cis_config_t *config, char *db_password, cis_db_t **out_db,
    cis_error_t *error)
{
    cis_db_config_t db_config;
    const char *host = admin_init_required(config, "database", "host");
    const char *port = admin_init_required(config, "database", "port");
    const char *name = admin_init_required(config, "database", "name");
    const char *user = admin_init_required(config, "database", "user");
    const char *password_file = admin_init_required(config, "database", "password_file");
    uint16_t port_number;
    if (host == NULL || name == NULL || user == NULL || password_file == NULL ||
        !admin_init_parse_port(port, &port_number) ||
        !admin_init_read_secret(password_file, db_password, ADMIN_INIT_SECRET_MAX))
        return CIS_ERR_INVALID_ARGUMENT;
    memset(&db_config, 0, sizeof(db_config));
    db_config.endpoint_type = CIS_DB_ENDPOINT_TCP;
    db_config.endpoint = (cis_str_view_t){host, strlen(host)};
    db_config.port = port_number;
    db_config.database = (cis_str_view_t){name, strlen(name)};
    db_config.username = (cis_str_view_t){user, strlen(user)};
    db_config.password = (cis_str_view_t){db_password, strlen(db_password)};
    db_config.pool_min = 1U;
    db_config.pool_max = 2U;
    db_config.connect_timeout_ms = 5000U;
    db_config.read_timeout_ms = 10000U;
    db_config.write_timeout_ms = 10000U;
    return cis_db_open(&db_config, out_db, error);
}

/* 交互式创建首位管理员；数据库中已有管理员时由 Repository 原子拒绝。 */
int main(int argc, char **argv)
{
    const char *config_path = ADMIN_INIT_CONFIG_DEFAULT;
    const char *login_name = NULL;
    cis_config_t *config = NULL;
    cis_password_hash_config_t password_policy;
    cis_db_t *db = NULL;
    cis_error_t error;
    char db_password[ADMIN_INIT_SECRET_MAX] = {0};
    char password[ADMIN_INIT_PASSWORD_MAX + 1U] = {0};
    char confirmation[ADMIN_INIT_PASSWORD_MAX + 1U] = {0};
    char error_key[64] = {0};
    size_t error_line = 0U;
    uint64_t principal_id = 0U;
    cis_status_t status;
    int index;
    memset(&error, 0, sizeof(error));
    if (geteuid() != 0 || !isatty(STDIN_FILENO)) {
        fputs("cis-admin-init must run as root from an interactive terminal\n", stderr);
        return 2;
    }
    for (index = 1; index < argc; ++index) {
        if (strcmp(argv[index], "--config") == 0 && index + 1 < argc)
            config_path = argv[++index];
        else if (strcmp(argv[index], "--login") == 0 && index + 1 < argc)
            login_name = argv[++index];
        else {
            fputs("Usage: cis-admin-init [--config PATH] --login LOGIN_NAME\n", stderr);
            return 2;
        }
    }
    if (login_name == NULL || login_name[0] == '\0' || strlen(login_name) > 128U) {
        fputs("a valid --login value is required\n", stderr);
        return 2;
    }
    status = cis_config_create(&config);
    if (status == CIS_OK) status = cis_config_load_file(config, config_path, &error_line);
    if (status == CIS_OK) status = cis_password_hash_config_load(
        config, &password_policy, error_key, sizeof(error_key));
    if (status != CIS_OK) {
        fprintf(stderr, "configuration validation failed: %s\n",
                error_key[0] != '\0' ? error_key : "configuration file");
        cis_config_destroy(config);
        return 1;
    }
    if (!admin_init_read_password("New administrator password: ", password, sizeof(password)) ||
        !admin_init_read_password("Confirm administrator password: ", confirmation,
                                  sizeof(confirmation)) ||
        strlen(password) < 12U || strcmp(password, confirmation) != 0) {
        fputs("password input failed, is too short, or does not match\n", stderr);
        OPENSSL_cleanse(password, sizeof(password));
        OPENSSL_cleanse(confirmation, sizeof(confirmation));
        cis_config_destroy(config);
        return 1;
    }
    status = admin_init_open_database(config, db_password, &db, &error);
    if (status == CIS_OK) {
        status = cis_admin_bootstrap_first(
            db, &password_policy,
            (cis_str_view_t){login_name, strlen(login_name)},
            (cis_bytes_view_t){(const uint8_t *)password, strlen(password)},
            (cis_str_view_t){login_name, strlen(login_name)},
            &principal_id, &error);
    }
    if (status == CIS_OK) {
        printf("Initial administrator created successfully (principal_id=%llu).\n",
               (unsigned long long)principal_id);
        puts("You can now sign in through the CIS management interface.");
    } else {
        fprintf(stderr, "administrator initialization failed: %s\n",
                error.message_key[0] != '\0' ? error.message_key : "internal error");
    }
    if (db != NULL) {
        (void)cis_db_close(db, 5000U, NULL);
        cis_db_destroy(db);
    }
    cis_config_destroy(config);
    OPENSSL_cleanse(db_password, sizeof(db_password));
    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(confirmation, sizeof(confirmation));
    return status == CIS_OK ? 0 : 1;
}
