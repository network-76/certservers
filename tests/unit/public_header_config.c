/* 验证 CIS 配置解析器公共头文件可独立包含。 */
#include "certservers/config/config.h"

int cis_public_header_config_smoke(void)
{
    cis_config_t *config = 0;
    return cis_config_create(&config) == CIS_OK ? 1 : 0;
}
