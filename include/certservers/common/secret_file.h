/*
 * 中文接口说明：受保护秘密文件读取与内存清理。
 * 只接受普通文件、可信所有者和受限权限；读取失败时清空目标缓冲区。
 */
#ifndef CERTSERVERS_COMMON_SECRET_FILE_H
#define CERTSERVERS_COMMON_SECRET_FILE_H

#include <stddef.h>
#include "certservers/common/error.h"
#include "certservers/common/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 安全读取秘密文件，去除末尾 CR/LF；缓冲区由调用方提供并拥有。 */
cis_status_t cis_secret_file_read(
    const char *path, void *buffer, size_t capacity,
    size_t *out_length, cis_error_t *out_error);

/* 使用 volatile 写清零敏感缓冲区，允许传入 NULL。 */
void cis_secret_buffer_clear(void *buffer, size_t length);

#ifdef __cplusplus
}
#endif
#endif
