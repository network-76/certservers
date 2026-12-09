/* 中文公共头文件 smoke：验证密钥备份应用服务接口可独立包含。 */
#include "certservers/modules/key/application/key_backup_service.h"

int cis_public_header_key_backup_service_smoke(void)
{
    cis_key_backup_key_find_fn find_key = cis_key_repository_find_summary_for_update;
    cis_key_backup_list_by_key_fn list_backups = cis_key_backup_repository_list_by_key;
    return find_key != NULL && list_backups != NULL ? 0 : 1;
}
