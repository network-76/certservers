/* 中文接口说明：密钥管理只读 HTTP API；响应仅包含密钥非敏感摘要，不返回私钥密文或硬件句柄。 */
#ifndef CERTSERVERS_API_KEY_MANAGEMENT_H
#define CERTSERVERS_API_KEY_MANAGEMENT_H
#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/identity/principal.h"
#include "certservers/modules/key/application/key_service.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 处理密钥列表和详情查询；仅接受当前会话主体并执行 key.manage 权限检查。 */
cis_status_t cis_api_key_management_handle(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    cis_key_service_t *key_service,
    const cis_auth_principal_t *principal);
#ifdef __cplusplus
}
#endif
#endif
