/* 验证统一授权 Repository 公共头文件可独立包含。 */
#include "certservers/repository/authorization.h"

int cis_public_header_authorization_smoke(void)
{
    cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    return (int)scope.type;
}
