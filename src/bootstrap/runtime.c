#define _POSIX_C_SOURCE 200809L
/* 中文模块说明：进程启动组合根，集中创建和销毁所有外部依赖及应用服务。 */
#include "certservers/bootstrap/runtime.h"
#include "certservers/platform/config/config.h"
#include "certservers/platform/database/db.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/runtime/database.h"
#include "certservers/modules/identity/application/directory_authentication.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CIS_BOOTSTRAP_ERROR_KEY_MAX 64U

struct cis_bootstrap_runtime {
    cis_config_t *config;
    cis_db_t *database;
    cis_directory_auth_service_t *directory_auth;
    cis_runtime_authentication_t *authentication;
    cis_http_server_config_t http_config;
    cis_api_health_state_t health;
};

/* 写入稳定错误键，不把密码、连接串等敏感配置放入错误信息。 */
static void bootstrap_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 解析严格无符号整数，拒绝空值、负数、尾随字符和溢出。 */
static int bootstrap_unsigned(const char *text, int base,
                              unsigned long maximum, unsigned long *out)
{
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0' || *text == '-') return 0;
    errno = 0;
    value = strtoul(text, &end, base);
    if (errno != 0 || end == text || *end != '\0' || value > maximum) return 0;
    *out = value;
    return 1;
}

/* 读取并验证 HTTP 服务配置，拒绝不安全的套接字权限和无效队列参数。 */
static int bootstrap_http_config(const cis_config_t *config,
                                 cis_http_server_config_t *out)
{
    const char *socket_path = cis_config_get(config, "server", "socket_path");
    const char *value;
    unsigned long mode = 0660U, workers = 4U, queue = 32U, body = 65536U;
    value = cis_config_get(config, "server", "socket_mode");
    if (value != NULL && !bootstrap_unsigned(value, 8, 0770U, &mode)) return 0;
    value = cis_config_get(config, "server", "worker_count");
    if (value != NULL && !bootstrap_unsigned(value, 10, 32U, &workers)) return 0;
    value = cis_config_get(config, "server", "queue_capacity");
    if (value != NULL && !bootstrap_unsigned(value, 10, 128U, &queue)) return 0;
    value = cis_config_get(config, "server", "max_body_size");
    if (value != NULL && !bootstrap_unsigned(value, 10, 1048576U, &body)) return 0;
    if (socket_path == NULL || socket_path[0] != '/' || workers == 0U || queue < workers || body == 0U ||
        (mode & 0007U) != 0U || (mode & 0111U) != 0U) return 0;
    memset(out, 0, sizeof(*out));
    out->socket_path = socket_path;
    out->socket_mode = (unsigned int)mode;
    out->worker_count = (size_t)workers;
    out->queue_capacity = (size_t)queue;
    out->max_body_size = (size_t)body;
    return 1;
}

/* 创建配置、数据库、目录认证和认证应用服务；失败时按逆序回滚。 */
cis_status_t cis_bootstrap_runtime_create(
    const char *config_path, cis_bootstrap_runtime_t **out_runtime,
    cis_error_t *out_error)
{
    cis_bootstrap_runtime_t *runtime;
    cis_password_hash_config_t password_policy;
    char error_key[CIS_BOOTSTRAP_ERROR_KEY_MAX] = {0};
    size_t error_line = 0U;
    cis_status_t status;
    if (out_runtime != NULL) *out_runtime = NULL;
    if (config_path == NULL || config_path[0] == '\0' || out_runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.arguments.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    runtime = (cis_bootstrap_runtime_t *)calloc(1U, sizeof(*runtime));
    if (runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, "bootstrap.allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    status = cis_config_create(&runtime->config);
    if (status != CIS_OK) goto failure;
    status = cis_config_load_file(runtime->config, config_path, &error_line);
    if (status != CIS_OK) {
        bootstrap_error(out_error, status, error_line != 0U
            ? "bootstrap.config.syntax_invalid" : "bootstrap.config.load_failed");
        goto failure;
    }
    memset(&password_policy, 0, sizeof(password_policy));
    status = cis_password_hash_config_load(runtime->config, &password_policy,
                                           error_key, sizeof(error_key));
    if (status != CIS_OK) {
        bootstrap_error(out_error, status, "bootstrap.password_policy.invalid");
        goto failure;
    }
    status = cis_runtime_database_open_from_config(runtime->config,
                                                    &runtime->database, out_error);
    if (status != CIS_OK) goto failure;
    if (cis_config_get(runtime->config, "ldap", "url") != NULL) {
        status = cis_directory_auth_service_create_from_config(
            runtime->database, runtime->config, &runtime->directory_auth, out_error);
        if (status != CIS_OK) goto failure;
    }
#ifdef CIS_WITH_TONGSUO
    status = cis_runtime_authentication_create(runtime->database, runtime->config,
        &password_policy, runtime->directory_auth, &runtime->authentication, out_error);
    if (status != CIS_OK) goto failure;
#endif
    if (!bootstrap_http_config(runtime->config, &runtime->http_config)) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.http_config.invalid");
        status = CIS_ERR_INVALID_ARGUMENT;
        goto failure;
    }
    /* Schema 版本就绪检查尚未接入，保持失败关闭，不提前宣告业务就绪。 */
    runtime->health.dependencies_ready = 0;
    bootstrap_error(out_error, CIS_OK, "ok");
    *out_runtime = runtime;
    return CIS_OK;
failure:
    (void)cis_bootstrap_runtime_destroy(runtime, NULL);
    if (out_error != NULL && out_error->code == CIS_OK)
        bootstrap_error(out_error, status, "bootstrap.initialization_failed");
    return status;
}

/* 按依赖逆序销毁认证、目录认证、数据库和配置对象。 */
cis_status_t cis_bootstrap_runtime_destroy(
    cis_bootstrap_runtime_t *runtime, cis_error_t *out_error)
{
    cis_status_t status;
    if (runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.handle.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
#ifdef CIS_WITH_TONGSUO
    cis_runtime_authentication_destroy(runtime->authentication);
#endif
    runtime->authentication = NULL;
    cis_directory_auth_service_destroy(runtime->directory_auth);
    runtime->directory_auth = NULL;
    if (runtime->database != NULL) {
        status = cis_runtime_database_close(runtime->database, 30000U, out_error);
        if (status != CIS_OK) return status;
        runtime->database = NULL;
    }
    cis_config_destroy(runtime->config);
    runtime->config = NULL;
    memset(runtime, 0, sizeof(*runtime));
    free(runtime);
    bootstrap_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 返回运行时持有的 HTTP 配置借用指针。 */
const cis_http_server_config_t *cis_bootstrap_http_config(
    const cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : &runtime->http_config;
}

/* 返回运行时持有的健康状态借用指针。 */
const cis_api_health_state_t *cis_bootstrap_health_state(
    const cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : &runtime->health;
}

/* 返回运行时持有的认证服务集合；基础构建中该值为 NULL。 */
cis_runtime_authentication_t *cis_bootstrap_authentication(
    cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : runtime->authentication;
}
