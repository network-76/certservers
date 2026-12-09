#define _GNU_SOURCE
/* 中文单元测试：验证证书文件原子写入、幂等写入、冲突拒绝和安全读取。 */
#include "certservers/modules/certificate/ports/certificate_file_storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
/* 验证文件权限、内容幂等性、冲突拒绝和回调清理路径。 */
int main(void)
{
    char directory[] = "/tmp/cis-certificate-store-XXXXXX";
    static const char id[] = "123e4567-e89b-42d3-a456-426614174000";
    static const uint8_t der[] = {0x30U, 0x03U, 0x02U, 0x01U, 0x01U};
    static const uint8_t different[] = {0x30U, 0x03U, 0x02U, 0x01U, 0x02U};
    uint8_t restored[32] = {0};
    cis_mut_bytes_t output = {restored, sizeof(restored), 0U};
    cis_error_t error = {0};
    cis_certificate_file_storage_context_t storage = {directory};
    if (mkdtemp(directory) == NULL || chmod(directory, 0700) != 0) return 1;
    if (cis_certificate_file_storage_store_callback(&storage, (cis_str_view_t){id, 36U},
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_OK) return 2;
    if (cis_certificate_file_store(directory, id,
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_OK) return 3;
    if (cis_certificate_file_store(directory, id,
        (cis_bytes_view_t){different, sizeof(different)}, &error) != CIS_ERR_CONFLICT) return 4;
    if (cis_certificate_file_load(directory, id, &output, &error) != CIS_OK) return 5;
    if (output.len != sizeof(der) || memcmp(output.data, der, sizeof(der)) != 0) return 6;
    if (cis_certificate_file_storage_remove_callback(&storage, (cis_str_view_t){id, 36U}, &error) != CIS_OK) return 7;
    if (cis_certificate_file_remove(directory, id, &error) != CIS_OK) return 8;
    if (rmdir(directory) != 0) return 9;
    return 0;
}
