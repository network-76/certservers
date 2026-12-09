/*
 * 中文接口说明：管理端 HTTP 会话中间件。
 * 中间件验证 Cookie 会话并创建请求级主体句柄；调用方负责在请求结束时销毁上下文。
 */
#ifndef CERTSERVERS_API_SESSION_MIDDLEWARE_H
#define CERTSERVERS_API_SESSION_MIDDLEWARE_H
#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/identity/principal.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_auth_principal_t *principal;
} cis_api_session_context_t;

/* 验证当前请求会话；状态变更请求还必须通过 HTTPS 同源及 CSRF 双提交校验。 */
cis_status_t cis_api_session_middleware_authenticate(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    cis_api_session_context_t *out_context);

/* 释放请求级主体句柄并清空上下文；允许传入空上下文。 */
void cis_api_session_context_destroy(cis_api_session_context_t *context);

#ifdef __cplusplus
}
#endif
#endif
