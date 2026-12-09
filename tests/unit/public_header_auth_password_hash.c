/* 验证密码派生公共头文件可独立包含，不要求系统 OpenSSL 头文件。 */
#include "certservers/modules/identity/ports/password_hasher.h"

int cis_public_header_auth_password_hash_smoke(void)
{
    cis_mut_bytes_t salt = {0};
    return salt.data == 0 ? (int)sizeof(cis_password_hash_config_t) : 0;
}
