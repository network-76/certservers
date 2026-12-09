/* 中文内部接口：管理员权限管理 HTTP 查询模块。 */
#ifndef CIS_API_ADMIN_ACCESS_INTERNAL_H
#define CIS_API_ADMIN_ACCESS_INTERNAL_H
#include "certservers/api/admin_access.h"
cis_status_t cis_api_admin_access_query_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, const char *path);
#endif
