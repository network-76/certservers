/* 验证密码哈希配置公共头文件可独立包含。 */
#include "certservers/config/password_hash.h"

int cis_public_header_password_hash_smoke(void)
{
    cis_password_hash_config_t config = {0};
    return (int)config.algorithm;
}
