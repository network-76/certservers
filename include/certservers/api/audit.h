/*
 * 中文接口说明：管理端审计查询 HTTP API。
 * 路由只负责协议适配；查询权限和访问审计由应用服务负责。
 */
#ifndef CERTSERVERS_API_AUDIT_H
#define CERTSERVERS_API_AUDIT_H
#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/identity/principal.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 处理审计事件分页查询；主体句柄来自路由层会话中间件，仅在本次请求有效。 */
cis_status_t cis_api_audit_handle(const cis_http_request_t *request,
    cis_http_response_t *response, cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal);
#ifdef __cplusplus
}
#endif
#endif
