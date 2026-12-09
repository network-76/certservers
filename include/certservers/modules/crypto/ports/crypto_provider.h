/* 中文端口接口：业务模块使用的通用密码学基础能力；不暴露 OpenSSL/Tongsuo 类型。 */
#ifndef CERTSERVERS_MODULES_CRYPTO_PORTS_CRYPTO_PROVIDER_H
#define CERTSERVERS_MODULES_CRYPTO_PORTS_CRYPTO_PROVIDER_H
#include <stddef.h>
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 生成指定长度的密码学安全随机字节；输出缓冲区由调用方提供。 */
cis_status_t cis_crypto_random_bytes(uint8_t *output, size_t length, cis_error_t *error);
/* 对输入数据计算 SHA-256 摘要；输出缓冲区至少容纳 32 字节。 */
cis_status_t cis_crypto_sha256(cis_bytes_view_t input, cis_mut_bytes_t *output, cis_error_t *error);
/* 安全清理敏感内存；允许传入空指针和零长度。 */
void cis_crypto_secure_clear(void *buffer, size_t length);
#ifdef __cplusplus
}
#endif
#endif
