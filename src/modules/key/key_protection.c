/* 中文模块说明：软件密钥私钥在线加密与解封；不负责持久化或在线保护材料来源。 */
#include "certservers/modules/key/ports/key_protection.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入擦除密钥和明文缓冲区。 */
static void key_protection_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不包含密钥材料的稳定错误。 */
static void key_protection_error(cis_error_t *error, cis_status_t status,
                                 const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 构造绑定密钥标识和算法的附加认证数据，防止密文跨密钥记录调换。 */
static cis_status_t key_protection_aad(cis_str_view_t key_id,
                                       cis_str_view_t algorithm,
                                       uint8_t *buffer, size_t capacity,
                                       size_t *length)
{
    static const char prefix[] = "CIS-KEY-PRIVATE-V1|";
    size_t required;
    if (key_id.data == NULL || key_id.len == 0U || key_id.len > 64U ||
        algorithm.data == NULL || algorithm.len == 0U || algorithm.len > 32U ||
        memchr(key_id.data, '\0', key_id.len) != NULL ||
        memchr(algorithm.data, '\0', algorithm.len) != NULL) return CIS_ERR_INVALID_ARGUMENT;
    required = sizeof(prefix) - 1U + key_id.len + 1U + algorithm.len;
    if (required > capacity) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(buffer, prefix, sizeof(prefix) - 1U);
    memcpy(buffer + sizeof(prefix) - 1U, key_id.data, key_id.len);
    buffer[sizeof(prefix) - 1U + key_id.len] = '|';
    memcpy(buffer + sizeof(prefix) + key_id.len, algorithm.data, algorithm.len);
    *length = required;
    return CIS_OK;
}

/* 使用独立在线保护密钥加密私钥 DER；nonce 每次随机生成且不复用。 */
cis_status_t cis_key_protection_seal_private(
    cis_crypto_engine_t *engine, cis_bytes_view_t online_key,
    cis_str_view_t key_id, cis_str_view_t algorithm,
    cis_bytes_view_t private_der, cis_key_sealed_material_t *sealed,
    cis_error_t *error)
{
    uint8_t aad_buffer[160];
    size_t aad_length = 0U;
    cis_mut_bytes_t nonce_view;
    cis_bytes_view_t aad_view;
    cis_status_t status;
    if (engine == NULL || private_der.data == NULL || private_der.len == 0U ||
        sealed == NULL || sealed->ciphertext.data == NULL ||
        sealed->ciphertext.capacity < private_der.len ||
        sealed->nonce.data == NULL || sealed->nonce.capacity < CIS_CRYPTO_GCM_NONCE_SIZE ||
        sealed->tag.data == NULL || sealed->tag.capacity < CIS_CRYPTO_GCM_TAG_SIZE) {
        key_protection_error(error, CIS_ERR_INVALID_ARGUMENT, "key.protection.seal.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_protection_aad(key_id, algorithm, aad_buffer, sizeof(aad_buffer), &aad_length);
    if (status != CIS_OK) {
        key_protection_error(error, status, "key.protection.aad.invalid");
        return status;
    }
    nonce_view = sealed->nonce;
    nonce_view.len = 0U;
    status = cis_crypto_engine_random_bytes(engine, &nonce_view, error);
    if (status != CIS_OK || nonce_view.len != CIS_CRYPTO_GCM_NONCE_SIZE) {
        key_protection_wipe(aad_buffer, sizeof(aad_buffer));
        key_protection_error(error, status == CIS_OK ? CIS_ERR_INTEGRITY : status,
                             "key.protection.nonce.failed");
        return status == CIS_OK ? CIS_ERR_INTEGRITY : status;
    }
    sealed->nonce.len = CIS_CRYPTO_GCM_NONCE_SIZE;
    aad_view.data = aad_buffer;
    aad_view.len = aad_length;
    status = cis_crypto_engine_sm4_gcm_encrypt(
        engine, online_key, (cis_bytes_view_t){sealed->nonce.data, sealed->nonce.len},
        aad_view, private_der, &sealed->ciphertext, &sealed->tag, error);
    cis_crypto_secure_clear(aad_buffer, sizeof(aad_buffer));
    if (status != CIS_OK) {
        cis_crypto_secure_clear(sealed->ciphertext.data, sealed->ciphertext.capacity);
        sealed->ciphertext.len = 0U;
        sealed->nonce.len = 0U;
        sealed->tag.len = 0U;
    }
    return status;
}

/* 通过相同 AAD 验证密钥记录绑定关系后解密私钥 DER。 */
cis_status_t cis_key_protection_unseal_private(
    cis_crypto_engine_t *engine, cis_bytes_view_t online_key,
    cis_str_view_t key_id, cis_str_view_t algorithm,
    cis_bytes_view_t ciphertext, cis_bytes_view_t nonce,
    cis_bytes_view_t tag, cis_mut_bytes_t *private_der,
    cis_error_t *error)
{
    uint8_t aad_buffer[160];
    size_t aad_length = 0U;
    cis_status_t status;
    if (engine == NULL || private_der == NULL || private_der->data == NULL ||
        ciphertext.data == NULL || ciphertext.len == 0U ||
        nonce.data == NULL || nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        tag.data == NULL || tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
        private_der->capacity < ciphertext.len) {
        key_protection_error(error, CIS_ERR_INVALID_ARGUMENT, "key.protection.unseal.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_protection_aad(key_id, algorithm, aad_buffer, sizeof(aad_buffer), &aad_length);
    if (status != CIS_OK) {
        key_protection_error(error, status, "key.protection.aad.invalid");
        return status;
    }
    status = cis_crypto_engine_sm4_gcm_decrypt(
        engine, online_key, nonce, (cis_bytes_view_t){aad_buffer, aad_length},
        ciphertext, tag, private_der, error);
    cis_crypto_secure_clear(aad_buffer, sizeof(aad_buffer));
    if (status != CIS_OK) {
        cis_crypto_secure_clear(private_der->data, private_der->capacity);
        private_der->len = 0U;
    }
    return status;
}
