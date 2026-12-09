/*
 * 中文接口说明：管理员权限管理 HTTP API。
 * 调用方必须传入 Router 会话中间件为当前请求创建的主体句柄；本接口不接受客户端自报操作者身份。
 */
#ifndef CERTSERVERS_API_ADMIN_ACCESS_H
#define CERTSERVERS_API_ADMIN_ACCESS_H
#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/identity/principal.h"
#ifdef __cplusplus
extern "C" {
#endif

/* 处理管理员账号、角色、权限点目录及主体角色分配 API。 */
cis_status_t cis_api_admin_access_handle(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal);

#ifdef __cplusplus
}
#endif
#endif
