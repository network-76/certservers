/* 中文模块说明：HTTP 入站适配器，集中管理 API 路由匹配和分派顺序。 */
#include "router.h"
#include <stdio.h>
#ifdef CIS_WITH_TONGSUO
#include "certservers/api/authentication.h"
#include "certservers/api/audit.h"
#include "certservers/api/session_middleware.h"
#include "certservers/api/admin_access.h"
#include "certservers/api/key_management.h"
#endif
#include <stdlib.h>
#include <string.h>

struct cis_http_router {
    cis_runtime_authentication_t *authentication;
    cis_key_service_t *key_service;
    cis_api_health_state_t health;
};

/* 创建路由上下文并复制健康状态；认证服务由 bootstrap 持有。 */
cis_status_t cis_http_router_create(
    cis_runtime_authentication_t *authentication,
    cis_key_service_t *key_service,
    const cis_api_health_state_t *health,
    cis_http_router_t **out_router)
{
    cis_http_router_t *router;
    if (out_router != NULL) *out_router = NULL;
    if (out_router == NULL || health == NULL) return CIS_ERR_INVALID_ARGUMENT;
    router = (cis_http_router_t *)calloc(1U, sizeof(*router));
    if (router == NULL) return CIS_ERR_RESOURCE_EXHAUSTED;
    router->authentication = authentication;
    router->key_service = key_service;
    router->health = *health;
    *out_router = router;
    return CIS_OK;
}

/* 先处理公开认证端点，再对其余管理 API 执行统一会话与 CSRF 中间件。 */
cis_status_t cis_http_router_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    void *user_data)
{
    cis_http_router_t *router = (cis_http_router_t *)user_data;
    cis_status_t status;
    if (request == NULL || response == NULL || router == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
#ifdef CIS_WITH_TONGSUO
    if (router->authentication != NULL &&
        strncmp(request->target, "/api/v1/", 8U) == 0) {
        cis_api_session_context_t context = {NULL};
        status = cis_api_authentication_handle(request, response, router->authentication);
        if (status != CIS_ERR_NOT_FOUND) return status;
        status = cis_api_session_middleware_authenticate(
            request, response, router->authentication, &context);
        if (status != CIS_OK) return CIS_OK;
        status = cis_api_audit_handle(request, response,
                                      router->authentication, context.principal);
        if (status == CIS_ERR_NOT_FOUND)
            status = cis_api_admin_access_handle(
                request, response, router->authentication, context.principal);
        if (status == CIS_ERR_NOT_FOUND && router->key_service != NULL)
            status = cis_api_key_management_handle(
                request, response, router->authentication,
                router->key_service, context.principal);
        cis_api_session_context_destroy(&context);
        if (status != CIS_ERR_NOT_FOUND) return status;
    }
#endif
    status = cis_api_health_handle(request, response, &router->health);
    if (status != CIS_OK) return status;
    if (response->status_code == 404U) {
        (void)snprintf(response->body, sizeof(response->body),
                       "{\"error\":\"not_found\"}");
        response->body_length = strlen(response->body);
    }
    return CIS_OK;
}

/* 释放路由上下文，不销毁 bootstrap 所有的认证服务。 */
void cis_http_router_destroy(cis_http_router_t *router)
{
    if (router == NULL) return;
    memset(router, 0, sizeof(*router));
    free(router);
}
