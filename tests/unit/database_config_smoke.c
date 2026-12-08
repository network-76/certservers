#define _POSIX_C_SOURCE 200809L
#include "certservers/common/secret_file.h"
#include "certservers/config/config.h"
#include "certservers/db/config.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 写入测试文件并保证完整落盘；测试文件不包含真实凭据。 */
static int db_config_test_write(const char *path, const char *content, mode_t mode)
{
    size_t total = 0U, length = strlen(content);
    int descriptor = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (descriptor < 0) return 0;
    if (fchmod(descriptor, mode) != 0) { close(descriptor); return 0; }
    while (total < length) {
        ssize_t count = write(descriptor, content + total, length - total);
        if (count <= 0) { close(descriptor); return 0; }
        total += (size_t)count;
    }
    return close(descriptor) == 0;
}

/* 根据秘密文件路径生成数据库配置，测试默认值和显式参数解析。 */
static int db_config_test_write_config(const char *path, const char *secret,
                                       const char *extra)
{
    char content[2048];
    int length = snprintf(content, sizeof(content),
        "[database]\n"
        "socket_path = /tmp/cis-test-mariadb.sock\n"
        "name = cis_test\n"
        "user = cis_test\n"
        "password_file = %s\n"
        "pool_min = 1\n"
        "pool_max = 4\n"
        "connect_timeout_seconds = 2\n"
        "read_timeout_seconds = 3\n"
        "write_timeout_seconds = 4\n%s",
        secret, extra != NULL ? extra : "");
    return length > 0 && (size_t)length < sizeof(content) &&
           db_config_test_write(path, content, 0600);
}

/* 验证数据库配置解析、秘密文件权限、TCP 拒绝和密码缓冲区清理。 */
int main(void)
{
    char directory[] = "/tmp/cis-db-config-XXXXXX";
    char config_path[256], secret_path[256], link_path[256];
    cis_config_t *config = NULL;
    cis_db_runtime_config_t runtime;
    cis_error_t error;
    size_t secret_length = 0U;
    char secret_buffer[64];
    cis_status_t status;
    int result = 1;
    if (mkdtemp(directory) == NULL) return 1;
    (void)snprintf(config_path, sizeof(config_path), "%s/cis.conf", directory);
    (void)snprintf(secret_path, sizeof(secret_path), "%s/db-password", directory);
    (void)snprintf(link_path, sizeof(link_path), "%s/db-password-link", directory);
    memset(&runtime, 0, sizeof(runtime));
    memset(secret_buffer, 0, sizeof(secret_buffer));
    if (!db_config_test_write(secret_path, "test-db-secret\n", 0600) ||
        !db_config_test_write_config(config_path, secret_path, NULL) ||
        cis_config_create(&config) != CIS_OK ||
        cis_config_load_file(config, config_path, NULL) != CIS_OK) {
        fputs("database config fixture creation failed\n", stderr);
        goto cleanup;
    }
    status = cis_db_runtime_config_load(config, &runtime, &error);
    if (status != CIS_OK || runtime.connection.endpoint_type != CIS_DB_ENDPOINT_UNIX_SOCKET ||
        strcmp(runtime.connection.endpoint.data, "/tmp/cis-test-mariadb.sock") != 0 ||
        runtime.connection.pool_min != 1U || runtime.connection.pool_max != 4U ||
        runtime.connection.connect_timeout_ms != 2000U ||
        runtime.connection.read_timeout_ms != 3000U ||
        runtime.connection.write_timeout_ms != 4000U ||
        runtime.password_length != strlen("test-db-secret") ||
        memcmp(runtime.password, "test-db-secret", runtime.password_length) != 0) {
        fputs("database runtime configuration parse failed\n", stderr);
        goto cleanup;
    }
    cis_db_runtime_config_clear(&runtime);
    if (runtime.password_length != 0U || runtime.password[0] != '\0') {
        fputs("database runtime secret was not cleared\n", stderr);
        goto cleanup;
    }
    if (!db_config_test_write(secret_path, "test-db-secret\n", 0644)) goto cleanup;
    status = cis_secret_file_read(secret_path, secret_buffer, sizeof(secret_buffer),
                                  &secret_length, &error);
    if (status != CIS_ERR_PERMISSION_DENIED) {
        fputs("world-readable secret file was accepted\n", stderr);
        goto cleanup;
    }
    if (chmod(secret_path, 0600) != 0 || symlink(secret_path, link_path) != 0) goto cleanup;
    status = cis_secret_file_read(link_path, secret_buffer, sizeof(secret_buffer),
                                  &secret_length, &error);
    if (status != CIS_ERR_PERMISSION_DENIED) {
        fputs("secret file symlink was accepted\n", stderr);
        goto cleanup;
    }
    if (!db_config_test_write_config(config_path, secret_path,
                                     "host = 127.0.0.1\nport = 3306\n") ||
        cis_config_load_file(config, config_path, NULL) != CIS_OK) goto cleanup;
    status = cis_db_runtime_config_load(config, &runtime, &error);
    if (status != CIS_ERR_UNSUPPORTED) {
        fputs("unencrypted TCP database configuration was accepted\n", stderr);
        goto cleanup;
    }
    result = 0;
cleanup:
    cis_db_runtime_config_clear(&runtime);
    cis_secret_buffer_clear(secret_buffer, sizeof(secret_buffer));
    if (config != NULL) cis_config_destroy(config);
    (void)unlink(link_path);
    (void)unlink(secret_path);
    (void)unlink(config_path);
    (void)rmdir(directory);
    return result;
}
