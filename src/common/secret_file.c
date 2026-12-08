#define _POSIX_C_SOURCE 200809L
#include "certservers/common/secret_file.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 清除缓冲区并避免编译器删除安全擦除写入。 */
void cis_secret_buffer_clear(void *buffer, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)buffer;
    while (buffer != NULL && length-- > 0U) *cursor++ = 0U;
}

/* 检查非 root 服务进程是否属于 root 所有秘密文件的可读组。 */
static int cis_secret_group_member(gid_t group)
{
    gid_t *groups = NULL;
    int count, i, found = 0;
    if (getegid() == group) return 1;
    count = getgroups(0, NULL);
    if (count <= 0) return 0;
    groups = (gid_t *)calloc((size_t)count, sizeof(*groups));
    if (groups == NULL) return 0;
    count = getgroups(count, groups);
    for (i = 0; i < count; ++i)
        if (groups[i] == group) { found = 1; break; }
    free(groups);
    return found;
}

/* 设置不包含路径或秘密内容的稳定错误信息。 */
static void cis_secret_error(cis_error_t *error, cis_status_t status,
                             const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 安全读取受保护文件，并拒绝符号链接、宽松权限、NUL 和超长内容。 */
cis_status_t cis_secret_file_read(
    const char *path, void *buffer, size_t capacity,
    size_t *out_length, cis_error_t *out_error)
{
    struct stat info;
    unsigned char extra;
    size_t total = 0U, expected;
    int descriptor;
    ssize_t count;
    cis_status_t status = CIS_ERR_PERMISSION_DENIED;
    if (out_length != NULL) *out_length = 0U;
    if (buffer != NULL && capacity > 0U) cis_secret_buffer_clear(buffer, capacity);
    if (path == NULL || *path == '\0' || buffer == NULL ||
        capacity < 2U || out_length == NULL) {
        cis_secret_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "secret_file.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) goto done;
    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) ||
        (info.st_mode & (S_IROTH | S_IWGRP | S_IWOTH | S_IXUSR |
                         S_IXGRP | S_IXOTH | S_ISUID | S_ISGID)) != 0 ||
        (info.st_uid != 0U && info.st_uid != geteuid()) ||
        (info.st_uid == 0U && geteuid() != 0U &&
         (info.st_mode & S_IRGRP) != 0 &&
         !cis_secret_group_member(info.st_gid)) ||
        info.st_size <= 0 || (uintmax_t)info.st_size >= capacity) {
        (void)close(descriptor);
        goto done;
    }
    expected = (size_t)info.st_size;
    while (total < expected) {
        count = read(descriptor, (unsigned char *)buffer + total, expected - total);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            (void)close(descriptor);
            goto done;
        }
        total += (size_t)count;
    }
    do { count = read(descriptor, &extra, 1U); } while (count < 0 && errno == EINTR);
    (void)close(descriptor);
    if (count != 0 || memchr(buffer, '\0', total) != NULL) goto done;
    while (total > 0U &&
           (((unsigned char *)buffer)[total - 1U] == '\n' ||
            ((unsigned char *)buffer)[total - 1U] == '\r'))
        --total;
    if (total == 0U) goto done;
    *out_length = total;
    cis_secret_error(out_error, CIS_OK, "ok");
    return CIS_OK;

done:
    cis_secret_buffer_clear(buffer, capacity);
    cis_secret_error(out_error, status, "secret_file.unavailable_or_unsafe");
    return status;
}
