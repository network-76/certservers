#include "certservers/api/health.h"

#include <stdio.h>
#include <string.h>

/* 设置健康检查响应，统一禁止缓存探针结果。 */
static void cis_api_health_response(cis_http_response_t *response,
                                    unsigned int status, const char *state)
{
    int length;
    response->status_code = status;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    length = snprintf(response->body, sizeof(response->body),
                      "{\"status\":\"%s\"}", state);
    response->body_length = length > 0 && (size_t)length < sizeof(response->body)
        ? (size_t)length : 0U;
}

/* 仅处理 GET 健康检查；未知路径由后续 API 路由层处理。 */
cis_status_t cis_api_health_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    void *user_data)
{
    const cis_api_health_state_t *state =
        (const cis_api_health_state_t *)user_data;
    if (request == NULL || response == NULL) return CIS_ERR_INVALID_ARGUMENT;
    if (strcmp(request->target, "/api/v1/health/live") == 0) {
        if (strcmp(request->method, "GET") != 0) {
            cis_api_health_response(response, 405U, "method_not_allowed");
            return CIS_OK;
        }
        cis_api_health_response(response, 200U, "alive");
        return CIS_OK;
    }
    if (strcmp(request->target, "/api/v1/health/ready") == 0) {
        if (strcmp(request->method, "GET") != 0) {
            cis_api_health_response(response, 405U, "method_not_allowed");
            return CIS_OK;
        }
        if (state != NULL && state->dependencies_ready != 0) {
            cis_api_health_response(response, 200U, "ready");
        } else {
            cis_api_health_response(response, 503U, "not_ready");
        }
        return CIS_OK;
    }
    cis_api_health_response(response, 404U, "not_found");
    return CIS_OK;
}
