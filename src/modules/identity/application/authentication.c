/*
 * 中文模块说明：统一登录与会话签发应用服务。
 * 先完成所选身份源认证，再使用返回的服务端主体句柄创建持久化会话；任何一步失败均不返回令牌。
 */
#include "certservers/modules/identity/application/authentication.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct cis_authentication_service {
    cis_local_auth_service_t *local_service;
    cis_directory_auth_service_t *directory_service;
    cis_auth_session_service_t *session_service;
};

/* 设置统一登录应用服务错误码和稳定消息键。 */
static void authentication_error(cis_error_t *error, cis_status_t status,
                                 const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 创建统一登录服务；下层服务由调用方管理生命周期。 */
cis_status_t cis_authentication_service_create(
    cis_local_auth_service_t *local_service,
    cis_directory_auth_service_t *directory_service,
    cis_auth_session_service_t *session_service,
    cis_authentication_service_t **out_service, cis_error_t *out_error)
{
    cis_authentication_service_t *service;
    if (out_service != NULL) *out_service = NULL;
    if (local_service == NULL || session_service == NULL || out_service == NULL) {
        authentication_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.login_service_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service = (cis_authentication_service_t *)calloc(1U, sizeof(*service));
    if (service == NULL) {
        authentication_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                             "auth.login_service_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    service->local_service = local_service;
    service->directory_service = directory_service;
    service->session_service = session_service;
    *out_service = service;
    authentication_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 释放统一登录服务包装对象，不影响借用的下层服务。 */
void cis_authentication_service_destroy(cis_authentication_service_t *service)
{
    if (service == NULL) return;
    memset(service, 0, sizeof(*service));
    free(service);
}

/* 完成指定身份源认证并签发对应认证方式的会话令牌。 */
static cis_status_t authentication_login(
    cis_authentication_service_t *service, uint8_t directory_auth,
    cis_str_view_t login_name, cis_bytes_view_t password,
    cis_str_view_t client_metadata, char *out_token,
    size_t token_capacity, size_t *out_token_length, cis_error_t *out_error)
{
    cis_auth_principal_t *principal = NULL;
    cis_status_t status;
    if (out_token_length != NULL) *out_token_length = 0U;
    if (out_token != NULL && token_capacity > 0U) out_token[0] = '\0';
    if (service == NULL || out_token == NULL || out_token_length == NULL ||
        token_capacity < CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE ||
        directory_auth > 1U) {
        authentication_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.login_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (directory_auth != 0U) {
        if (service->directory_service == NULL) {
            authentication_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                 "auth.directory_auth_not_configured");
            return CIS_ERR_DEPENDENCY_UNAVAILABLE;
        }
        status = cis_directory_authenticate(service->directory_service,
            login_name, password, &principal, out_error);
    } else {
        status = cis_local_authenticate(service->local_service,
            login_name, password, &principal, out_error);
    }
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_session_create(service->session_service, principal,
        directory_auth != 0U ? 2U : 1U, client_metadata,
        out_token, token_capacity, out_token_length, out_error);
    if (status != CIS_OK) {
        memset(out_token, 0, token_capacity);
        *out_token_length = 0U;
    }
cleanup:
    if (principal != NULL) cis_auth_principal_release(principal);
    return status;
}

/* 验证本地管理员账号并签发本地密码认证会话。 */
cis_status_t cis_authentication_login_local(
    cis_authentication_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error)
{
    return authentication_login(service, 0U, login_name, password,
        client_metadata, out_token, token_capacity, out_token_length, out_error);
}

/* 验证企业目录员工身份并签发企业目录认证会话。 */
cis_status_t cis_authentication_login_directory(
    cis_authentication_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error)
{
    return authentication_login(service, 1U, login_name, password,
        client_metadata, out_token, token_capacity, out_token_length, out_error);
}


/* 使用本地认证服务配置生成管理账号密码哈希，HTTP 层不接触底层算法策略。 */
cis_status_t cis_authentication_hash_local_password(
    cis_authentication_service_t *service, cis_bytes_view_t password,
    char *out_hash, size_t hash_capacity, size_t *out_hash_length,
    cis_error_t *out_error)
{
    if (service == NULL) {
        authentication_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.password_hash_service_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return cis_local_auth_hash_password(service->local_service, password,
        out_hash, hash_capacity, out_hash_length, out_error);
}

/* 撤销当前会话，后续请求必须重新认证。 */
cis_status_t cis_authentication_logout(
    cis_authentication_service_t *service, cis_str_view_t token,
    cis_error_t *out_error)
{
    if (service == NULL) {
        authentication_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.logout_service_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return cis_auth_session_revoke(service->session_service, token,
        CIS_AUTH_SESSION_REVOKE_LOGOUT, out_error);
}
