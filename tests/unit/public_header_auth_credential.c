/* 验证本地凭据 Repository 公共头文件可独立包含。 */
#include "certservers/repository/auth_credential.h"

int cis_public_header_auth_credential_smoke(void)
{
    cis_auth_credential_record_t record = {0};
    return (int)record.account_status;
}
