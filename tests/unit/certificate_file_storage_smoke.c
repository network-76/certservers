#define _GNU_SOURCE
/* 中文单元测试：验证证书文件安全目录、原子写入、幂等性和符号链接防护。 */
#include "certservers/modules/certificate/ports/certificate_file_storage.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 验证安全存储的正常流程、异常路径和目录/文件权限边界。 */
int main(void)
{
    char directory[] = "/tmp/cis-certificate-store-XXXXXX";
    char target[] = "/tmp/cis-certificate-target-XXXXXX";
    char link_path[256];
    static const char id[] = "123e4567-e89b-42d3-a456-426614174000";
    static const char link_id[] = "223e4567-e89b-42d3-a456-426614174000";
    static const char missing_id[] = "323e4567-e89b-42d3-a456-426614174000";
    static const uint8_t der[] = {0x30U, 0x03U, 0x02U, 0x01U, 0x01U};
    static const uint8_t different[] = {0x30U, 0x03U, 0x02U, 0x01U, 0x02U};
    uint8_t restored[32] = {0};
    cis_mut_bytes_t output = {restored, sizeof(restored), 0U};
    cis_error_t error = {0};
    cis_certificate_file_storage_context_t storage = {directory};
    int target_fd = -1;
    struct stat file_info;
    if (mkdtemp(directory) == NULL || chmod(directory, 0700) != 0) return 1;
    target_fd = mkstemp(target);
    if (target_fd < 0 || write(target_fd, der, sizeof(der)) != (ssize_t)sizeof(der))
        return 2;
    if (close(target_fd) != 0) return 3;
    target_fd = -1;
    if (cis_certificate_file_storage_store_callback(&storage, (cis_str_view_t){id, 36U},
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_OK) return 4;
    if (cis_certificate_file_store(directory, id,
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_OK) return 5;
    if (cis_certificate_file_store(directory, id,
        (cis_bytes_view_t){different, sizeof(different)}, &error) != CIS_ERR_CONFLICT) return 6;
    if (cis_certificate_file_load(directory, id, &output, &error) != CIS_OK) return 7;
    if (output.len != sizeof(der) || memcmp(output.data, der, sizeof(der)) != 0) return 8;
    (void)snprintf(link_path, sizeof(link_path), "%s/%s.der", directory, id);
    if (stat(link_path, &file_info) != 0 || (file_info.st_mode & 0777) != 0600) return 19;

    /* 最终文件名是符号链接时不得跟随链接或覆盖链接目标。 */
    (void)snprintf(link_path, sizeof(link_path), "%s/%s.der", directory, link_id);
    if (symlink(target, link_path) != 0) return 9;
    if (cis_certificate_file_store(directory, link_id,
        (cis_bytes_view_t){different, sizeof(different)}, &error) != CIS_ERR_CONFLICT) return 10;
    output.len = 99U;
    if (cis_certificate_file_load(directory, link_id, &output, &error) != CIS_ERR_INTEGRITY ||
        output.len != 0U) return 20;
    memset(restored, 0, sizeof(restored));
    output.len = 99U;
    if (cis_certificate_file_load(directory, missing_id, &output, &error) != CIS_ERR_INTEGRITY ||
        output.len != 0U) return 11;
    if (cis_certificate_file_store(directory, "../escape",
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_ERR_INVALID_ARGUMENT) return 12;

    /* 组/其他用户可访问的存储目录必须失败关闭。 */
    if (chmod(directory, 0755) != 0) return 13;
    if (cis_certificate_file_store(directory, missing_id,
        (cis_bytes_view_t){der, sizeof(der)}, &error) != CIS_ERR_PERMISSION_DENIED) return 14;
    if (chmod(directory, 0700) != 0) return 15;

    if (cis_certificate_file_storage_remove_callback(&storage, (cis_str_view_t){id, 36U}, &error) != CIS_OK) return 16;
    if (cis_certificate_file_remove(directory, id, &error) != CIS_OK) return 17;
    if (unlink(link_path) != 0 || unlink(target) != 0 || rmdir(directory) != 0) return 18;
    return 0;
}
