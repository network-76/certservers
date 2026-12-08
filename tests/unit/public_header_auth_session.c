/* 验证认证会话 Repository 公共头文件可独立包含。 */
#include "certservers/repository/auth_session.h"

int cis_public_header_auth_session_smoke(void)
{
    cis_auth_session_record_t record = {0};
    return (int)record.authn_method +
           (int)CIS_AUTH_SESSION_TOKEN_HASH_SIZE;
}
