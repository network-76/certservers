/* 验证统一授权应用接口可独立包含，不依赖内部主体句柄头文件。 */
#include "certservers/application/authorization.h"

int cis_public_header_application_authorization_smoke(void)
{
    cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    cis_auth_principal_t *principal = NULL;
    (void)principal;
    return (int)scope.type;
}
