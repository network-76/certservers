/* 中文模块说明：集中创建和销毁 CIS 运行时认证相关应用服务。 */
#include "certservers/runtime/authentication.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct cis_runtime_authentication {
    cis_db_t *db;
    cis_local_auth_service_t *local;
    cis_auth_session_service_t *session;
    cis_authentication_service_t *login;
    cis_audit_query_service_t *audit;
    cis_admin_access_service_t *admin_access;
    uint32_t absolute_timeout_seconds;
};

/* 设置稳定错误键，不把配置秘密写入日志或错误文本。 */
static void runtime_auth_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 解析严格十进制正整数并检查策略边界。 */
static int runtime_auth_number(const cis_config_t *config, const char *key,
                               uint32_t fallback, uint32_t minimum,
                               uint32_t maximum, uint32_t *out)
{
    const char *text = cis_config_get(config, "authentication", key);
    char *end = NULL;
    unsigned long value;
    if (text == NULL) { *out = fallback; return 1; }
    {
        const unsigned char *cursor = (const unsigned char *)text;
        if (*cursor == '\0') return 0;
        while (*cursor != '\0') {
            if (!isdigit(*cursor)) return 0;
            ++cursor;
        }
    }
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < minimum || value > maximum) return 0;
    *out = (uint32_t)value;
    return 1;
}

/* 创建完整认证服务集合；任何子服务失败均按逆序回滚。 */
cis_status_t cis_runtime_authentication_create(
    cis_db_t *db, const cis_config_t *config,
    const cis_password_hash_config_t *password_policy,
    cis_directory_auth_service_t *directory_service,
    cis_runtime_authentication_t **out_runtime, cis_error_t *out_error)
{
    cis_runtime_authentication_t *runtime;
    uint32_t failures, lock_seconds, idle_seconds, absolute_seconds;
    cis_status_t status;
    if (out_runtime != NULL) *out_runtime = NULL;
    if (db == NULL || config == NULL || password_policy == NULL || out_runtime == NULL ||
        !runtime_auth_number(config, "failure_threshold", 5U, 1U, 100U, &failures) ||
        !runtime_auth_number(config, "lock_seconds", 900U, 1U, 86400U, &lock_seconds) ||
        !runtime_auth_number(config, "session_idle_seconds", 1800U, 60U, 604800U, &idle_seconds) ||
        !runtime_auth_number(config, "session_absolute_seconds", 28800U, 300U, 2592000U, &absolute_seconds) ||
        idle_seconds > absolute_seconds) {
        runtime_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT, "authentication.config.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    runtime = (cis_runtime_authentication_t *)calloc(1U, sizeof(*runtime));
    if (runtime == NULL) {
        runtime_auth_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, "authentication.allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    runtime->db = db;
    runtime->absolute_timeout_seconds = absolute_seconds;
    status = cis_local_auth_service_create(db, password_policy, failures, lock_seconds,
                                           &runtime->local, out_error);
    if (status != CIS_OK) goto failure;
    status = cis_auth_session_service_create(db, idle_seconds, absolute_seconds,
                                             &runtime->session, out_error);
    if (status != CIS_OK) goto failure;
    status = cis_authentication_service_create(runtime->local, directory_service,
        runtime->session, &runtime->login, out_error);
    if (status != CIS_OK) goto failure;
    status = cis_audit_query_service_create(db, &runtime->audit, out_error);
    if (status != CIS_OK) goto failure;
    status = cis_admin_access_service_create(db, &runtime->admin_access, out_error);
    if (status != CIS_OK) goto failure;
    *out_runtime = runtime;
    runtime_auth_error(out_error, CIS_OK, "ok");
    return CIS_OK;
failure:
    cis_runtime_authentication_destroy(runtime);
    return status;
}

/* 按依赖逆序释放服务对象；数据库和目录认证对象不归本模块所有。 */
void cis_runtime_authentication_destroy(cis_runtime_authentication_t *runtime)
{
    if (runtime == NULL) return;
    cis_admin_access_service_destroy(runtime->admin_access);
    cis_audit_query_service_destroy(runtime->audit);
    cis_authentication_service_destroy(runtime->login);
    cis_auth_session_service_destroy(runtime->session);
    cis_local_auth_service_destroy(runtime->local);
    memset(runtime, 0, sizeof(*runtime));
    free(runtime);
}

/* 返回运行时集合拥有的统一登录服务。 */
cis_authentication_service_t *cis_runtime_authentication_login_service(
    cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? NULL : runtime->login;
}

/* 返回运行时集合拥有的审计查询服务。 */
cis_audit_query_service_t *cis_runtime_authentication_audit_service(
    cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? NULL : runtime->audit;
}

/* 返回运行时集合拥有的会话服务。 */
cis_auth_session_service_t *cis_runtime_authentication_session_service(
    cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? NULL : runtime->session;
}

/* 返回会话绝对有效期，供 HTTP Cookie Max-Age 与服务端策略保持一致。 */
uint32_t cis_runtime_authentication_session_absolute_seconds(
    const cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? 0U : runtime->absolute_timeout_seconds;
}


/* 返回运行时集合借用的数据库连接池；调用方不得改变其生命周期。 */
cis_db_t *cis_runtime_authentication_database(
    cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? NULL : runtime->db;
}

/* 返回运行时集合拥有的管理员权限管理服务。 */
cis_admin_access_service_t *cis_runtime_authentication_admin_access_service(
    cis_runtime_authentication_t *runtime)
{
    return runtime == NULL ? NULL : runtime->admin_access;
}
