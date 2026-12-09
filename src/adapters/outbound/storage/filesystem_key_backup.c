#define _GNU_SOURCE
/* 中文模块说明：将备份密文安全写入本地受控目录，使用 openat 和 O_NOFOLLOW 防止路径逃逸。 */
#include "certservers/modules/key/providers/filesystem_backup_storage.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 设置不包含存储路径或密文内容的稳定错误键。 */
static void filesystem_backup_error(cis_error_t *error, cis_status_t status,
                                    const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验对象定位符为 UUID 风格文件名，不允许路径分隔符或点路径。 */
static int filesystem_backup_locator_valid(cis_str_view_t locator)
{
    size_t i;
    if (locator.data == NULL || locator.len != 36U) return 0;
    for (i = 0U; i < locator.len; ++i) {
        char ch = locator.data[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              ch == '-')) return 0;
    }
    return 1;
}

/* 打开并验证受控目录；拒绝符号链接、非目录及组/其他用户权限。 */
static int filesystem_backup_open_root(cis_filesystem_backup_storage_t *storage,
                                       cis_error_t *error)
{
    struct stat info;
    int fd = open(storage->root_directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0777) != 0700) {
        if (fd >= 0) close(fd);
        filesystem_backup_error(error, CIS_ERR_PERMISSION_DENIED,
                                "key.backup.storage.directory_invalid");
        return -1;
    }
    return fd;
}

/* 循环写入完整密文并处理 EINTR。 */
static cis_status_t filesystem_backup_write_all(int fd, cis_bytes_view_t data,
                                                cis_error_t *error)
{
    size_t offset = 0U;
    while (offset < data.len) {
        ssize_t count = write(fd, data.data + offset, data.len - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            filesystem_backup_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                    "key.backup.storage.write_failed");
            return CIS_ERR_DEPENDENCY_UNAVAILABLE;
        }
        offset += (size_t)count;
    }
    return CIS_OK;
}

/* 以独占创建方式写入密文文件，设置 0600 权限并 fsync 文件数据。 */
static cis_status_t filesystem_backup_write(void *context, cis_str_view_t locator,
                                            cis_bytes_view_t ciphertext,
                                            cis_error_t *error)
{
    cis_filesystem_backup_storage_t *storage = (cis_filesystem_backup_storage_t *)context;
    char filename[42];
    int root_fd = -1;
    int file_fd = -1;
    cis_status_t status;
    if (storage == NULL || !filesystem_backup_locator_valid(locator) ||
        ciphertext.data == NULL || ciphertext.len == 0U || ciphertext.len > 4096U) {
        filesystem_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "key.backup.storage.write_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    (void)snprintf(filename, sizeof(filename), "%.*s.blob", (int)locator.len, locator.data);
    root_fd = filesystem_backup_open_root(storage, error);
    if (root_fd < 0) return CIS_ERR_PERMISSION_DENIED;
    file_fd = openat(root_fd, filename, O_WRONLY | O_CREAT | O_EXCL |
                     O_CLOEXEC | O_NOFOLLOW, 0600);
    if (file_fd < 0) {
        status = errno == EEXIST ? CIS_ERR_CONFLICT : CIS_ERR_DEPENDENCY_UNAVAILABLE;
        filesystem_backup_error(error, status, "key.backup.storage.create_failed");
        goto cleanup;
    }
    status = filesystem_backup_write_all(file_fd, ciphertext, error);
    if (status == CIS_OK && (fsync(file_fd) != 0 || fsync(root_fd) != 0)) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        filesystem_backup_error(error, status, "key.backup.storage.sync_failed");
    }
    if (status != CIS_OK) {
        (void)unlinkat(root_fd, filename, 0);
        (void)fsync(root_fd);
    }
cleanup:
    if (file_fd >= 0) close(file_fd);
    if (root_fd >= 0) close(root_fd);
    return status;
}

/* 读取受控目录内的普通密文文件，检查权限、文件类型和长度上限。 */
static cis_status_t filesystem_backup_read(void *context, cis_str_view_t locator,
                                           cis_mut_bytes_t *ciphertext,
                                           cis_error_t *error)
{
    cis_filesystem_backup_storage_t *storage = (cis_filesystem_backup_storage_t *)context;
    char filename[42];
    struct stat info;
    int root_fd = -1;
    int file_fd = -1;
    size_t offset = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    if (storage == NULL || !filesystem_backup_locator_valid(locator) ||
        ciphertext == NULL || ciphertext->data == NULL || ciphertext->capacity == 0U) {
        filesystem_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "key.backup.storage.read_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    ciphertext->len = 0U;
    (void)snprintf(filename, sizeof(filename), "%.*s.blob", (int)locator.len, locator.data);
    root_fd = filesystem_backup_open_root(storage, error);
    if (root_fd < 0) return CIS_ERR_PERMISSION_DENIED;
    file_fd = openat(root_fd, filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (file_fd < 0 || fstat(file_fd, &info) != 0 || !S_ISREG(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0777) != 0600 || info.st_size <= 0 ||
        (uint64_t)info.st_size > ciphertext->capacity ||
        (uint64_t)info.st_size > 4096U) {
        filesystem_backup_error(error, CIS_ERR_INTEGRITY,
                                "key.backup.storage.file_invalid");
        goto cleanup;
    }
    while (offset < (size_t)info.st_size) {
        ssize_t count = read(file_fd, ciphertext->data + offset,
                             (size_t)info.st_size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            filesystem_backup_error(error, status, "key.backup.storage.read_failed");
            goto cleanup;
        }
        offset += (size_t)count;
    }
    ciphertext->len = offset;
    status = CIS_OK;
    filesystem_backup_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        memset(ciphertext->data, 0, ciphertext->capacity);
        ciphertext->len = 0U;
    }
    if (file_fd >= 0) close(file_fd);
    if (root_fd >= 0) close(root_fd);
    return status;
}

/* 幂等删除备份密文文件；不存在视为已删除。 */
static cis_status_t filesystem_backup_remove(void *context, cis_str_view_t locator,
                                             cis_error_t *error)
{
    cis_filesystem_backup_storage_t *storage = (cis_filesystem_backup_storage_t *)context;
    char filename[42];
    int root_fd;
    if (storage == NULL || !filesystem_backup_locator_valid(locator)) {
        filesystem_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "key.backup.storage.remove_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    (void)snprintf(filename, sizeof(filename), "%.*s.blob", (int)locator.len, locator.data);
    root_fd = filesystem_backup_open_root(storage, error);
    if (root_fd < 0) return CIS_ERR_PERMISSION_DENIED;
    if (unlinkat(root_fd, filename, 0) != 0 && errno != ENOENT) {
        close(root_fd);
        filesystem_backup_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                "key.backup.storage.remove_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    if (fsync(root_fd) != 0) {
        close(root_fd);
        filesystem_backup_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                "key.backup.storage.remove_sync_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    close(root_fd);
    filesystem_backup_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 初始化本地文件备份存储端口；不自动创建目录，避免错误路径被静默创建。 */
cis_status_t cis_filesystem_backup_storage_init(
    cis_filesystem_backup_storage_t *storage,
    cis_key_backup_storage_t *interface,
    const char *root_directory,
    cis_error_t *error)
{
    struct stat info;
    int fd;
    if (storage == NULL || interface == NULL || root_directory == NULL ||
        root_directory[0] != '/' || strlen(root_directory) >= sizeof(storage->root_directory)) {
        filesystem_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "key.backup.storage.init_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    (void)snprintf(storage->root_directory, sizeof(storage->root_directory),
                   "%s", root_directory);
    fd = filesystem_backup_open_root(storage, error);
    if (fd < 0) return CIS_ERR_PERMISSION_DENIED;
    if (fstat(fd, &info) != 0) {
        close(fd);
        filesystem_backup_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                "key.backup.storage.stat_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    close(fd);
    interface->context = storage;
    interface->write = filesystem_backup_write;
    interface->read = filesystem_backup_read;
    interface->remove = filesystem_backup_remove;
    filesystem_backup_error(error, CIS_OK, "ok");
    return CIS_OK;
}
