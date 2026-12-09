/*
 * 中文接口说明：统一登录应用服务。
 * 本层协调本地管理账号认证、企业目录人员认证与持久化会话签发；不处理 HTTP/Cookie。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_APPLICATION_AUTHENTICATION_H
#define CERTSERVERS_MODULES_IDENTITY_APPLICATION_AUTHENTICATION_H

#include <stddef.h>
#include "certservers/application/auth_session.h"
#include "certservers/application/directory_authentication.h"
#include "certservers/application/local_authentication.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_authentication_service cis_authentication_service_t;

/* 创建统一登录服务；传入的认证服务和会话服务由调用方拥有，本对象仅借用。 */
cis_status_t cis_authentication_service_create(
    cis_local_auth_service_t *local_service,
    cis_directory_auth_service_t *directory_service,
    cis_auth_session_service_t *session_service,
    cis_authentication_service_t **out_service, cis_error_t *out_error);

/* 销毁统一登录服务包装对象，不销毁其借用的下层服务。 */
void cis_authentication_service_destroy(cis_authentication_service_t *service);

/* 本地管理员账号登录；成功后创建 authn_method=1 的会话并返回一次性令牌。 */
cis_status_t cis_authentication_login_local(
    cis_authentication_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error);

/* 企业目录员工登录；成功后创建 authn_method=2 的会话并返回一次性令牌。 */
cis_status_t cis_authentication_login_directory(
    cis_authentication_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error);

/* 使用本地身份服务的当前密码策略为新增管理账号生成哈希记录。 */
cis_status_t cis_authentication_hash_local_password(
    cis_authentication_service_t *service, cis_bytes_view_t password,
    char *out_hash, size_t hash_capacity, size_t *out_hash_length,
    cis_error_t *out_error);

/* 注销当前会话；令牌只用于服务端摘要查询，不写入日志或数据库。 */
cis_status_t cis_authentication_logout(
    cis_authentication_service_t *service, cis_str_view_t token,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
