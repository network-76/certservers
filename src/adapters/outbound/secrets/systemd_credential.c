#define _GNU_SOURCE
/* 中文模块说明：从 systemd 凭据目录读取 SM4-128 在线保护密钥，不读取普通配置文件。 */
#include "certservers/modules/key/providers/systemd_credential.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 安全清理凭据输出缓冲区，避免读取失败后残留部分秘密。 */
static void systemd_credential_wipe(void *buffer, size_t length)
{
    volatile unsigned char *bytes = (volatile unsigned char *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置稳定错误键，不泄漏凭据路径或文件内容。 */
static void systemd_credential_error(cis_error_t *error, cis_status_t status,
                                     const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 从 systemd 注入的凭据目录读取恰好 16 字节的 SM4-128 密钥。 */
static cis_status_t systemd_credential_unlock(void *context,
                                              cis_mut_bytes_t *out_key,
                                              cis_error_t *error)
{
    cis_systemd_credential_provider_t *provider =
        (cis_systemd_credential_provider_t *)context;
    const char *directory = getenv("CREDENTIALS_DIRECTORY");
    int directory_fd = -1;
    int credential_fd = -1;
    struct stat directory_stat;
    struct stat credential_stat;
    size_t total = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    if (provider == NULL || out_key == NULL || out_key->data == NULL ||
        out_key->capacity < 16U || directory == NULL || directory[0] != '/') {
        systemd_credential_error(error, CIS_ERR_INVALID_STATE,
                                 "key.systemd_credential.directory_unavailable");
        return CIS_ERR_INVALID_STATE;
    }
    directory_fd = open(directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (directory_fd < 0 || fstat(directory_fd, &directory_stat) != 0 ||
        !S_ISDIR(directory_stat.st_mode)) {
        systemd_credential_error(error, status, "key.systemd_credential.directory_invalid");
        goto cleanup;
    }
    credential_fd = openat(directory_fd, provider->credential_name,
                           O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (credential_fd < 0 || fstat(credential_fd, &credential_stat) != 0 ||
        !S_ISREG(credential_stat.st_mode) || credential_stat.st_uid != geteuid() ||
        credential_stat.st_size != 16 ||
        (credential_stat.st_mode & 0077) != 0 ||
        (credential_stat.st_mode & 0400) == 0 ||
        (credential_stat.st_mode & 0200) != 0) {
        systemd_credential_error(error, status, "key.systemd_credential.file_invalid");
        goto cleanup;
    }
    while (total < 16U) {
        ssize_t count = read(credential_fd, out_key->data + total, 16U - total);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            systemd_credential_error(error, status, "key.systemd_credential.read_failed");
            goto cleanup;
        }
        total += (size_t)count;
    }
    out_key->len = total;
    status = CIS_OK;
    systemd_credential_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        systemd_credential_wipe(out_key->data, out_key->capacity);
        out_key->len = 0U;
    }
    if (credential_fd >= 0) close(credential_fd);
    if (directory_fd >= 0) close(directory_fd);
    return status;
}

/* systemd 凭据按次读取，不在适配器对象中缓存密钥。 */
static void systemd_credential_lock(void *context)
{
    (void)context;
}

/* 初始化只读凭据来源并绑定通用在线保护端口。 */
cis_status_t cis_systemd_credential_provider_init(
    cis_systemd_credential_provider_t *provider,
    cis_online_protector_t *protector,
    const char *credential_name,
    cis_error_t *error)
{
    size_t i;
    if (provider == NULL || protector == NULL || credential_name == NULL ||
        credential_name[0] == '\0' ||
        strlen(credential_name) >= CIS_SYSTEMD_CREDENTIAL_NAME_MAX) {
        systemd_credential_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.systemd_credential.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; credential_name[i] != '\0'; ++i) {
        char ch = credential_name[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
            systemd_credential_error(error, CIS_ERR_INVALID_ARGUMENT,
                                     "key.systemd_credential.name_invalid");
            return CIS_ERR_INVALID_ARGUMENT;
        }
    }
    memset(provider, 0, sizeof(*provider));
    (void)snprintf(provider->credential_name, sizeof(provider->credential_name),
                   "%s", credential_name);
    protector->context = provider;
    protector->unlock = systemd_credential_unlock;
    protector->lock = systemd_credential_lock;
    systemd_credential_error(error, CIS_OK, "ok");
    return CIS_OK;
}
