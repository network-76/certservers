/* 中文公共头文件 smoke：验证密钥备份应用服务接口可独立包含。 */
#include "certservers/modules/key/application/key_backup_service.h"

/* 仅验证函数类型声明可见，不在头文件 smoke 目标中引入实现链接依赖。 */
int cis_public_header_key_backup_service_smoke(void)
{
    return sizeof(cis_key_backup_key_find_fn) > 0U &&
           sizeof(cis_key_backup_list_by_key_fn) > 0U ? 0 : 1;
}
