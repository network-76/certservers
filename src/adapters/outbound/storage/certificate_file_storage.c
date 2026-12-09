/* 中文适配器：使用目录文件描述符、无跟随符号链接和原子链接保存公开证书 DER。 */
#define _GNU_SOURCE
#include "certservers/modules/certificate/ports/certificate_file_storage.h"
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

/* 生成稳定错误键，不将本地路径和证书内容写入日志。 */
static void certificate_file_error(cis_error_t *error, cis_status_t status,
                                   const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}
/* 只接受标准 UUID 文本，防止路径穿越和特殊文件名。 */
static int certificate_file_id_valid(const char *id)
{
    size_t i;
    if (id == NULL || strlen(id) != 36U) return 0;
    for (i = 0U; i < 36U; ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (id[i] != '-') return 0;
        } else if (!((id[i] >= '0' && id[i] <= '9') ||
                     (id[i] >= 'a' && id[i] <= 'f') ||
                     (id[i] >= 'A' && id[i] <= 'F'))) return 0;
    }
    return 1;
}
/* 校验 ID 视图并复制为有界 NUL 结尾 UUID，供文件适配器使用。 */
static int certificate_file_copy_id(cis_str_view_t view, char output[37])
{
    if (view.data == NULL || view.len != 36U ||
        memchr(view.data, '\0', view.len) != NULL) return 0;
    memcpy(output, view.data, 36U);
    output[36] = '\0';
    return certificate_file_id_valid(output);
}
/* 将签发应用的存储回调映射到本地安全目录适配器。 */
cis_status_t cis_certificate_file_storage_store_callback(
    void *context, cis_str_view_t certificate_id,
    cis_bytes_view_t der, cis_error_t *error)
{
    cis_certificate_file_storage_context_t *storage =
        (cis_certificate_file_storage_context_t *)context;
    char id[37];
    if (storage == NULL || storage->directory == NULL ||
        !certificate_file_copy_id(certificate_id, id)) {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.callback_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return cis_certificate_file_store(storage->directory, id, der, error);
}
/* 将签发应用的文件清理回调映射到本地安全目录适配器。 */
cis_status_t cis_certificate_file_storage_remove_callback(
    void *context, cis_str_view_t certificate_id, cis_error_t *error)
{
    cis_certificate_file_storage_context_t *storage =
        (cis_certificate_file_storage_context_t *)context;
    char id[37];
    if (storage == NULL || storage->directory == NULL ||
        !certificate_file_copy_id(certificate_id, id)) {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.callback_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return cis_certificate_file_remove(storage->directory, id, error);
}
/* 安全打开服务数据目录；拒绝符号链接及组/其他用户可写目录。 */
static int certificate_file_open_directory(const char *path, cis_error_t *error)
{
    struct stat info;
    int fd;
    if (path == NULL || path[0] != '/') {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.directory_invalid");
        return -1;
    }
    fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode) ||
        info.st_uid != geteuid() || (info.st_mode & 0077) != 0) {
        if (fd >= 0) close(fd);
        certificate_file_error(error, CIS_ERR_PERMISSION_DENIED,
                               "certificate.storage.directory_unsafe");
        return -1;
    }
    return fd;
}
/* 对已存在文件进行逐字节幂等比较，拒绝同 ID 不同证书的覆盖。 */
static cis_status_t certificate_file_compare(int dirfd, const char *name,
    cis_bytes_view_t expected, cis_error_t *error)
{
    uint8_t buffer[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    struct stat info;
    size_t offset = 0U;
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0077) != 0 || info.st_size < 0 ||
        (size_t)info.st_size != expected.len) {
        if (fd >= 0) close(fd);
        certificate_file_error(error, CIS_ERR_CONFLICT,
                               "certificate.storage.id_conflict");
        return CIS_ERR_CONFLICT;
    }
    while (offset < expected.len) {
        ssize_t count = read(fd, buffer + offset, expected.len - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            close(fd);
            certificate_file_error(error, CIS_ERR_INTERNAL,
                                   "certificate.storage.read_failed");
            return CIS_ERR_INTERNAL;
        }
        offset += (size_t)count;
    }
    close(fd);
    if (memcmp(buffer, expected.data, expected.len) != 0) {
        certificate_file_error(error, CIS_ERR_CONFLICT,
                               "certificate.storage.id_conflict");
        return CIS_ERR_CONFLICT;
    }
    certificate_file_error(error, CIS_OK, "ok");
    return CIS_OK;
}
/* 完整写入 DER，fsync 临时文件后通过 linkat 原子创建最终文件名。 */
cis_status_t cis_certificate_file_store(const char *directory,
    const char *certificate_id, cis_bytes_view_t der, cis_error_t *error)
{
    char final_name[48], temp_name[96];
    uint8_t random[8];
    struct stat info;
    size_t offset = 0U;
    int dirfd = -1, fd = -1, temp_created = 0;
    temp_name[0] = '\0';
    cis_status_t status = CIS_ERR_INTERNAL;
    if (!certificate_file_id_valid(certificate_id) || der.data == NULL ||
        der.len == 0U || der.len > CIS_CRYPTO_X509_CERTIFICATE_DER_MAX) {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.store_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    dirfd = certificate_file_open_directory(directory, error);
    if (dirfd < 0) return error != NULL ? error->code : CIS_ERR_PERMISSION_DENIED;
    (void)snprintf(final_name, sizeof(final_name), "%s.der", certificate_id);
    if (fstatat(dirfd, final_name, &info, AT_SYMLINK_NOFOLLOW) == 0) {
        status = certificate_file_compare(dirfd, final_name, der, error);
        close(dirfd);
        return status;
    }
    if (errno != ENOENT || getrandom(random, sizeof(random), 0) != (ssize_t)sizeof(random))
        goto cleanup;
    (void)snprintf(temp_name, sizeof(temp_name),
                   ".%s.%02x%02x%02x%02x%02x%02x%02x%02x.tmp", certificate_id,
                   random[0], random[1], random[2], random[3],
                   random[4], random[5], random[6], random[7]);
    fd = openat(dirfd, temp_name,
                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) goto cleanup;
    temp_created = 1;
    while (offset < der.len) {
        ssize_t count = write(fd, der.data + offset, der.len - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) goto cleanup;
        offset += (size_t)count;
    }
    if (fsync(fd) != 0 || close(fd) != 0) { fd = -1; goto cleanup; }
    fd = -1;
    if (linkat(dirfd, temp_name, dirfd, final_name, 0) != 0) {
        if (errno == EEXIST) {
            status = certificate_file_compare(dirfd, final_name, der, error);
            goto cleanup;
        }
        goto cleanup;
    }
    if (unlinkat(dirfd, temp_name, 0) == 0) temp_created = 0;
    if (temp_created || fsync(dirfd) != 0) {
        status = CIS_ERR_OUTCOME_UNKNOWN;
        certificate_file_error(error, status,
                               "certificate.storage.directory_sync_unknown");
        goto cleanup;
    }
    status = CIS_OK;
    certificate_file_error(error, CIS_OK, "ok");
cleanup:
    if (fd >= 0) close(fd);
    if (dirfd >= 0) {
        if (temp_created && temp_name[0] != '\0') (void)unlinkat(dirfd, temp_name, 0);
        close(dirfd);
    }
    if (status != CIS_OK && (error == NULL || error->code == CIS_OK))
        certificate_file_error(error, CIS_ERR_INTERNAL, "certificate.storage.store_failed");
    return status;
}
/* 按严格 UUID 文件名删除证书文件；unlinkat 不会跟随最终路径的符号链接。 */
cis_status_t cis_certificate_file_remove(const char *directory,
    const char *certificate_id, cis_error_t *error)
{
    char name[48];
    int dirfd;
    if (!certificate_file_id_valid(certificate_id)) {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.remove_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    dirfd = certificate_file_open_directory(directory, error);
    if (dirfd < 0) return error != NULL ? error->code : CIS_ERR_PERMISSION_DENIED;
    (void)snprintf(name, sizeof(name), "%s.der", certificate_id);
    if (unlinkat(dirfd, name, 0) != 0 && errno != ENOENT) {
        close(dirfd);
        certificate_file_error(error, CIS_ERR_INTERNAL,
                               "certificate.storage.remove_failed");
        return CIS_ERR_INTERNAL;
    }
    if (fsync(dirfd) != 0) {
        close(dirfd);
        certificate_file_error(error, CIS_ERR_INTERNAL,
                               "certificate.storage.directory_sync_failed");
        return CIS_ERR_INTERNAL;
    }
    close(dirfd);
    certificate_file_error(error, CIS_OK, "ok");
    return CIS_OK;
}
/* 读取文件前检查常规文件类型、文件大小和无符号链接约束。 */
cis_status_t cis_certificate_file_load(const char *directory,
    const char *certificate_id, cis_mut_bytes_t *der, cis_error_t *error)
{
    char name[48];
    struct stat info;
    size_t offset = 0U;
    int dirfd, fd;
    if (!certificate_file_id_valid(certificate_id) || der == NULL ||
        der->data == NULL || der->capacity == 0U) {
        certificate_file_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "certificate.storage.load_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    der->len = 0U;
    dirfd = certificate_file_open_directory(directory, error);
    if (dirfd < 0) return error != NULL ? error->code : CIS_ERR_PERMISSION_DENIED;
    (void)snprintf(name, sizeof(name), "%s.der", certificate_id);
    fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    close(dirfd);
    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0077) != 0 || info.st_size <= 0 ||
        (size_t)info.st_size > der->capacity ||
        (size_t)info.st_size > CIS_CRYPTO_X509_CERTIFICATE_DER_MAX) {
        if (fd >= 0) close(fd);
        certificate_file_error(error, CIS_ERR_INTEGRITY,
                               "certificate.storage.file_invalid");
        return CIS_ERR_INTEGRITY;
    }
    while (offset < (size_t)info.st_size) {
        ssize_t count = read(fd, der->data + offset, (size_t)info.st_size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            close(fd);
            memset(der->data, 0, der->capacity);
            certificate_file_error(error, CIS_ERR_INTERNAL,
                                   "certificate.storage.read_failed");
            return CIS_ERR_INTERNAL;
        }
        offset += (size_t)count;
    }
    close(fd);
    der->len = offset;
    certificate_file_error(error, CIS_OK, "ok");
    return CIS_OK;
}
