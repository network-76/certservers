/* 验证 CIS 配置解析器公共头文件可独立包含。 */
#include "certservers/config/config.h"

int cis_public_header_config_smoke(void)
{
    cis_config_t *config = 0;
    return config == 0 ? (int)sizeof(cis_status_t) : 0;
}
