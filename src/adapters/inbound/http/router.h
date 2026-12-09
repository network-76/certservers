/*
 * 中文接口说明：HTTP 入站适配器的版本化路由分发器。
 * 仅依赖 HTTP 传输接口和 API 处理器，不拥有业务服务生命周期。
 */
#ifndef CIS_HTTP_ROUTER_H
#define CIS_HTTP_ROUTER_H
#include "certservers/api/health.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/key/application/key_service.h"
#include "certservers/platform/http/server.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct cis_http_router cis_http_router_t;
/* 创建路由上下文；服务指针均为借用关系，生命周期由 bootstrap 管理。 */
cis_status_t cis_http_router_create(
    cis_runtime_authentication_t *authentication,
    cis_key_service_t *key_service,
    const cis_api_health_state_t *health,
    cis_http_router_t **out_router);
/* 将 HTTP 请求按路由顺序分派给 API 处理器。 */
cis_status_t cis_http_router_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    void *user_data);
/* 释放路由上下文，不释放其借用的业务服务。 */
void cis_http_router_destroy(cis_http_router_t *router);
#ifdef __cplusplus
}
#endif
#endif
