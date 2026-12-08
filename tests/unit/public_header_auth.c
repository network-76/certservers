/* 验证身份与权限管理 Repository 公共头文件可独立包含。 */
#include "certservers/auth/principal.h"
#include "certservers/repository/auth.h"
#include "certservers/repository/auth_query.h"

int cis_public_header_auth_smoke(void)
{
    cis_auth_principal_input_t input = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER, {0}, {0}, {0}
    };
    cis_auth_principal_record_t record = {0};
    cis_auth_principal_t *principal = 0;
    cis_auth_principal_release(principal);
    return (int)input.type + (int)record.principal_type;
}
