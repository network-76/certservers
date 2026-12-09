/* 中文单元测试：验证密钥 API 的参数拒绝、方法白名单和未知路径处理。 */
#include "certservers/api/key_management.h"
#include <stdio.h>
#include <string.h>

/* 确认只读 API 不接受缺失运行时上下文、写方法或未知资源路径。 */
int main(void)
{
    cis_http_request_t request;
    cis_http_response_t response;
    cis_status_t status;
    cis_runtime_authentication_t *runtime =
        (cis_runtime_authentication_t *)(uintptr_t)1U;
    cis_key_service_t *key_service = (cis_key_service_t *)(uintptr_t)1U;
    const cis_auth_principal_t *principal =
        (const cis_auth_principal_t *)(uintptr_t)1U;

    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    (void)snprintf(request.method, sizeof(request.method), "GET");
    (void)snprintf(request.target, sizeof(request.target), "/api/v1/admin/keys");
    status = cis_api_key_management_handle(
        &request, &response, NULL, key_service, principal);
    if (status != CIS_ERR_INVALID_ARGUMENT) return 1;

    status = cis_api_key_management_handle(
        &request, &response, runtime, NULL, principal);
    if (status != CIS_ERR_INVALID_ARGUMENT) return 2;

    (void)snprintf(request.method, sizeof(request.method), "POST");
    status = cis_api_key_management_handle(
        &request, &response, runtime, key_service, principal);
    if (status != CIS_ERR_NOT_FOUND) return 3;

    (void)snprintf(request.method, sizeof(request.method), "GET");
    (void)snprintf(request.target, sizeof(request.target), "/api/v1/admin/keys/not-a-key");
    status = cis_api_key_management_handle(
        &request, &response, runtime, key_service, principal);
    if (status != CIS_ERR_NOT_FOUND) return 4;
    return 0;
}
