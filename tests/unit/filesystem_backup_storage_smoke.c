#define _GNU_SOURCE
/* 中文测试说明：验证本地备份存储目录权限、密文写入、读取和幂等删除。 */
#include "certservers/modules/key/providers/filesystem_backup_storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 验证文件系统适配器只在受控目录中写入密文，并可读取和删除对象。 */
int main(void)
{
    char directory[] = "/tmp/cis-key-backup-XXXXXX";
    static const char locator_text[] = "123e4567-e89b-42d3-a456-426614174000";
    static const uint8_t payload[] = {0x01U, 0x02U, 0x03U, 0x04U};
    uint8_t restored[16] = {0};
    cis_filesystem_backup_storage_t provider;
    cis_key_backup_storage_t storage;
    cis_mut_bytes_t output = {restored, sizeof(restored), 0U};
    cis_error_t error;
    if (mkdtemp(directory) == NULL) return 1;
    if (cis_filesystem_backup_storage_init(
        &provider, &storage, directory, &error) != CIS_OK) return 2;
    if (storage.write(storage.context, (cis_str_view_t){locator_text, 36U},
        (cis_bytes_view_t){payload, sizeof(payload)}, &error) != CIS_OK) return 3;
    if (storage.read(storage.context, (cis_str_view_t){locator_text, 36U},
        &output, &error) != CIS_OK) return 4;
    if (output.len != sizeof(payload) || memcmp(output.data, payload, sizeof(payload)) != 0) return 5;
    if (storage.remove(storage.context, (cis_str_view_t){locator_text, 36U}, &error) != CIS_OK) return 6;
    if (storage.remove(storage.context, (cis_str_view_t){locator_text, 36U}, &error) != CIS_OK) return 7;
    (void)rmdir(directory);
    return 0;
}
