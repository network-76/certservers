/* 中文测试说明：验证 HTTP 入站路由将健康探针与未知路径正确分派。 */
#include "router.h"
#include <stdio.h>
#include <string.h>

/* 验证健康探针返回就绪，并确保未知路径返回 404。 */
int main(void)
{
    cis_api_health_state_t health = {0};
    cis_http_router_t *router = NULL;
    cis_http_request_t request;
    cis_http_response_t response;
    cis_status_t status;
    status = cis_http_router_create(NULL, NULL, &health, &router);
    if (status != CIS_OK || router == NULL) return 1;
    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    (void)snprintf(request.method, sizeof(request.method), "GET");
    (void)snprintf(request.target, sizeof(request.target), "/api/v1/health/live");
    status = cis_http_router_handle(&request, &response, router);
    if (status != CIS_OK || response.status_code != 200U ||
        strstr(response.body, "alive") == NULL) {
        cis_http_router_destroy(router);
        return 2;
    }
    memset(&response, 0, sizeof(response));
    (void)snprintf(request.target, sizeof(request.target), "/api/v1/health/ready");
    status = cis_http_router_handle(&request, &response, router);
    if (status != CIS_OK || response.status_code != 503U ||
        strstr(response.body, "not_ready") == NULL) {
        cis_http_router_destroy(router);
        return 3;
    }
    memset(&response, 0, sizeof(response));
    (void)snprintf(request.target, sizeof(request.target), "/api/v1/unknown");
    status = cis_http_router_handle(&request, &response, router);
    if (status != CIS_OK || response.status_code != 404U) {
        cis_http_router_destroy(router);
        return 4;
    }
    cis_http_router_destroy(router);
    return 0;
}
