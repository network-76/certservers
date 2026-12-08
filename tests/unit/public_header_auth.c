/* 验证身份与权限管理 Repository 公共头文件可独立包含。 */
#include "certservers/repository/auth.h"

int cis_public_header_auth_smoke(void)
{
    cis_auth_principal_input_t input = {
        CIS_AUTH_PRINCIPAL_DIRECTORY_USER, {0}, {0}, {0}
    };
    return (int)input.type;
}
