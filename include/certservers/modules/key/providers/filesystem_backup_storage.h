/* 中文接口说明：受控本地文件系统密文备份存储适配器。 */
#ifndef CERTSERVERS_MODULES_KEY_PROVIDERS_FILESYSTEM_BACKUP_STORAGE_H
#define CERTSERVERS_MODULES_KEY_PROVIDERS_FILESYSTEM_BACKUP_STORAGE_H

#include <limits.h>

#include "certservers/modules/key/ports/key_backup.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char root_directory[PATH_MAX];
} cis_filesystem_backup_storage_t;

/* 初始化受控备份目录；目录必须预先创建、由服务账户拥有且权限不向组/其他用户开放。 */
cis_status_t cis_filesystem_backup_storage_init(
    cis_filesystem_backup_storage_t *storage,
    cis_key_backup_storage_t *interface,
    const char *root_directory,
    cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
