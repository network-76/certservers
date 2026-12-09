/*
 * 中文接口说明：管理端认证 HTTP API。
 * 路由只负责协议适配；认证、会话创建和撤销委托给认证应用服务。
 */
#ifndef CERTSERVERS_API_AUTHENTICATION_H
#define CERTSERVERS_API_AUTHENTICATION_H

#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 处理登录、注销和当前会话查询；运行时服务由主进程拥有。 */
cis_status_t cis_api_authentication_handle(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    cis_runtime_authentication_t *runtime);

#ifdef __cplusplus
}
#endif
#endif
