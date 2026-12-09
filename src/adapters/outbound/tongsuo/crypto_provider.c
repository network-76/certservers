/* 中文模块说明：铜锁密码学基础能力适配器，封装随机数、SHA-256 和敏感内存清理。 */
#include "certservers/modules/crypto/ports/crypto_provider.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

/* 写入稳定的密码学适配器错误码和消息键。 */
static void crypto_provider_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 生成密码学安全随机字节；失败时清理输出，避免使用部分随机数据。 */
cis_status_t cis_crypto_random_bytes(uint8_t *output, size_t length, cis_error_t *error)
{
    if (output == NULL || length == 0U || length > 2147483647U) {
        crypto_provider_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.random.invalid_buffer");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (RAND_bytes(output, (int)length) != 1) {
        OPENSSL_cleanse(output, length);
        crypto_provider_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, "crypto.random.unavailable");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    crypto_provider_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 对输入视图计算 SHA-256，并校验调用方提供的输出容量。 */
cis_status_t cis_crypto_sha256(cis_bytes_view_t input, cis_mut_bytes_t *output, cis_error_t *error)
{
    unsigned int digest_length = 0U;
    if ((input.data == NULL && input.len != 0U) || output == NULL ||
        output->data == NULL || output->capacity < 32U) {
        crypto_provider_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sha256.invalid_buffer");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    output->len = 0U;
    if (EVP_Digest(input.data, input.len, output->data, &digest_length, EVP_sha256(), NULL) != 1 ||
        digest_length != 32U) {
        OPENSSL_cleanse(output->data, output->capacity);
        crypto_provider_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE, "crypto.sha256.unavailable");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    output->len = digest_length;
    crypto_provider_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 使用底层密码库提供的安全清理原语擦除敏感缓冲区。 */
void cis_crypto_secure_clear(void *buffer, size_t length)
{
    if (buffer != NULL && length > 0U) OPENSSL_cleanse(buffer, length);
}
