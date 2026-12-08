#define _POSIX_C_SOURCE 200809L
#include "certservers/db/config.h"

#include "certservers/common/secret_file.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 设置数据库配置错误，不把密码文件内容或数据库密码写入错误对象。 */
static void cis_db_config_error(cis_error_t *error, cis_status_t status,
                                const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 读取正整数配置并检查范围、符号、尾随字符和整数溢出。 */
static int cis_db_config_number(const cis_config_t *config, const char *key,
                                unsigned long default_value,
                                unsigned long minimum, unsigned long maximum,
                                unsigned long *out_value)
{
    const char *text = cis_config_get(config, "database", key);
    char *end = NULL;
    unsigned long value;
    if (text == NULL) {
        value = default_value;
    } else {
        if (*text == '\0' || *text == '-') return 0;
        errno = 0;
        value = strtoul(text, &end, 10);
        if (errno != 0 || end == text || *end != '\0') return 0;
    }
    if (value < minimum || value > maximum) return 0;
    *out_value = value;
    return 1;
}

/* 将必需字符串映射为只读视图，并校验长度和内嵌 NUL。 */
static int cis_db_config_view(const cis_config_t *config, const char *key,
                              size_t maximum, cis_str_view_t *out_view)
{
    const char *value = cis_config_get(config, "database", key);
    size_t length;
    if (value == NULL || out_view == NULL) return 0;
    length = strlen(value);
    if (length == 0U || length > maximum) return 0;
    out_view->data = value;
    out_view->len = length;
    return 1;
}

/* 清理数据库运行配置中的秘密缓冲区和所有借用视图。 */
void cis_db_runtime_config_clear(cis_db_runtime_config_t *config)
{
    if (config == NULL) return;
    cis_secret_buffer_clear(config->password, sizeof(config->password));
    memset(config, 0, sizeof(*config));
}

/* 从配置文件安全读取 MariaDB Unix Socket 连接参数。 */
cis_status_t cis_db_runtime_config_load(
    const cis_config_t *config, cis_db_runtime_config_t *out_config,
    cis_error_t *out_error)
{
    cis_str_view_t socket_path = {NULL, 0U};
    cis_str_view_t database = {NULL, 0U};
    cis_str_view_t username = {NULL, 0U};
    cis_str_view_t password_file = {NULL, 0U};
    unsigned long pool_min, pool_max, connect_timeout, read_timeout, write_timeout;
    cis_status_t status;
    if (out_config != NULL) memset(out_config, 0, sizeof(*out_config));
    if (config == NULL || out_config == NULL) {
        cis_db_config_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                            "db.config_invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (cis_config_get(config, "database", "host") != NULL ||
        cis_config_get(config, "database", "port") != NULL) {
        cis_db_config_error(out_error, CIS_ERR_UNSUPPORTED,
                            "db.tcp_not_supported_use_unix_socket");
        return CIS_ERR_UNSUPPORTED;
    }
    if (!cis_db_config_view(config, "socket_path", 107U, &socket_path) ||
        socket_path.data[0] != '/' ||
        !cis_db_config_view(config, "name", 128U, &database) ||
        !cis_db_config_view(config, "user", 128U, &username) ||
        !cis_db_config_view(config, "password_file", 4096U, &password_file) ||
        password_file.data[0] != '/' ||
        !cis_db_config_number(config, "pool_min", 1U, 1U, 32U, &pool_min) ||
        !cis_db_config_number(config, "pool_max", 8U, 1U, 128U, &pool_max) ||
        pool_min > pool_max ||
        !cis_db_config_number(config, "connect_timeout_seconds", 5U, 1U, 60U,
                              &connect_timeout) ||
        !cis_db_config_number(config, "read_timeout_seconds", 10U, 1U, 120U,
                              &read_timeout) ||
        !cis_db_config_number(config, "write_timeout_seconds", 10U, 1U, 120U,
                              &write_timeout)) {
        cis_db_config_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                            "db.database_config_missing_or_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_secret_file_read(password_file.data, out_config->password,
                                  sizeof(out_config->password),
                                  &out_config->password_length, out_error);
    if (status != CIS_OK) {
        cis_db_runtime_config_clear(out_config);
        cis_db_config_error(out_error, CIS_ERR_PERMISSION_DENIED,
                            "db.password_file_unavailable_or_unsafe");
        return CIS_ERR_PERMISSION_DENIED;
    }
    out_config->connection.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    out_config->connection.endpoint = socket_path;
    out_config->connection.port = 0U;
    out_config->connection.database = database;
    out_config->connection.username = username;
    out_config->connection.password = (cis_str_view_t){
        out_config->password, out_config->password_length
    };
    out_config->connection.pool_min = (uint32_t)pool_min;
    out_config->connection.pool_max = (uint32_t)pool_max;
    out_config->connection.connect_timeout_ms = (uint32_t)connect_timeout * 1000U;
    out_config->connection.read_timeout_ms = (uint32_t)read_timeout * 1000U;
    out_config->connection.write_timeout_ms = (uint32_t)write_timeout * 1000U;
    cis_db_config_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}
