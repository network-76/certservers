/*
 * 中文接口说明：HTTP 健康检查路由。
 * 存活检查只确认进程与 HTTP 工作线程可响应；就绪检查由启动编排层提供依赖状态。
 */
#ifndef CERTSERVERS_API_HEALTH_H
#define CERTSERVERS_API_HEALTH_H

#include "certservers/platform/http/server.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int dependencies_ready;
} cis_api_health_state_t;

/* 处理 /api/v1/health/live 和 /api/v1/health/ready 两个只读探针。 */
cis_status_t cis_api_health_handle(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    void *user_data);

#ifdef __cplusplus
}
#endif
#endif
