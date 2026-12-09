/* 中文模块说明：密码服务端口的统一参数校验与调用分发，不依赖第三方密码库。 */
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include <stdio.h>
#include <string.h>

/* 写入密码服务统一错误对象，避免向调用方泄漏底层 SDK 错误细节。 */
static void crypto_engine_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验密钥生成参数和调用方输出缓冲区。 */
cis_status_t cis_crypto_engine_generate_sm2(
    cis_crypto_engine_t *engine, const cis_crypto_key_spec_t *spec,
    cis_crypto_key_material_t *out_key, cis_error_t *error)
{
    if (engine == NULL || engine->generate_sm2 == NULL || spec == NULL ||
        out_key == NULL || out_key->private_der.data == NULL ||
        out_key->public_der.data == NULL ||
        out_key->private_der.capacity == 0U || out_key->public_der.capacity == 0U ||
        spec->algorithm != CIS_CRYPTO_KEY_ALGORITHM_SM2 ||
        (spec->usage != CIS_CRYPTO_KEY_USAGE_SIGN &&
         spec->usage != CIS_CRYPTO_KEY_USAGE_ENCRYPT)) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.engine.generate.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    out_key->private_der.len = 0U;
    out_key->public_der.len = 0U;
    return engine->generate_sm2(engine->context, spec, out_key, error);
}

/* 校验签名参数后调用密码提供者执行 SM2/SM3 签名。 */
cis_status_t cis_crypto_engine_sign_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t message, cis_mut_bytes_t *out_signature,
    cis_error_t *error)
{
    if (engine == NULL || engine->sign_sm2 == NULL ||
        private_der.data == NULL || private_der.len == 0U ||
        (message.data == NULL && message.len != 0U) ||
        out_signature == NULL || out_signature->data == NULL ||
        out_signature->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.engine.sign.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    out_signature->len = 0U;
    return engine->sign_sm2(engine->context, private_der, message, out_signature, error);
}

/* 校验验签参数后调用密码提供者；签名不匹配由提供者映射为完整性错误。 */
cis_status_t cis_crypto_engine_verify_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t public_der,
    cis_bytes_view_t message, cis_bytes_view_t signature,
    cis_error_t *error)
{
    if (engine == NULL || engine->verify_sm2 == NULL ||
        public_der.data == NULL || public_der.len == 0U ||
        (message.data == NULL && message.len != 0U) ||
        signature.data == NULL || signature.len == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.engine.verify.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return engine->verify_sm2(engine->context, public_der, message, signature, error);
}


/* 计算 SM3 摘要；输出缓冲区由调用方提供且至少容纳 32 字节。 */
cis_status_t cis_crypto_engine_sm3_digest(cis_crypto_engine_t *engine,
                                           cis_bytes_view_t input,
                                           cis_mut_bytes_t *digest,
                                           cis_error_t *error)
{
    if (engine == NULL || engine->sm3_digest == NULL ||
        (input.data == NULL && input.len != 0U) ||
        digest == NULL || digest->data == NULL || digest->capacity < 32U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sm3.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    digest->len = 0U;
    return engine->sm3_digest(engine->context, input, digest, error);
}

/* 生成随机字节；输出长度与容量由调用方管理。 */
cis_status_t cis_crypto_engine_random_bytes(cis_crypto_engine_t *engine,
                                             cis_mut_bytes_t *output,
                                             cis_error_t *error)
{
    if (engine == NULL || engine->random_bytes == NULL || output == NULL ||
        output->data == NULL || output->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.random.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    output->len = 0U;
    return engine->random_bytes(engine->context, output, error);
}

/* 校验 SM4-GCM 输入并调用提供者；不允许弱密钥长度或错误 nonce 长度。 */
cis_status_t cis_crypto_engine_sm4_gcm_encrypt(
    cis_crypto_engine_t *engine, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t plaintext,
    cis_mut_bytes_t *ciphertext, cis_mut_bytes_t *tag, cis_error_t *error)
{
    if (engine == NULL || engine->sm4_gcm_encrypt == NULL ||
        key.data == NULL || key.len != 16U ||
        nonce.data == NULL || nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        (aad.data == NULL && aad.len != 0U) ||
        (plaintext.data == NULL && plaintext.len != 0U) ||
        ciphertext == NULL || ciphertext->data == NULL ||
        ciphertext->capacity < plaintext.len || tag == NULL ||
        tag->data == NULL || tag->capacity < CIS_CRYPTO_GCM_TAG_SIZE) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sm4_gcm.encrypt.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    ciphertext->len = 0U;
    tag->len = 0U;
    return engine->sm4_gcm_encrypt(engine->context, key, nonce, aad, plaintext,
                                   ciphertext, tag, error);
}

/* 调用认证解密；失败时擦除所有可能包含部分明文的输出缓冲区。 */
cis_status_t cis_crypto_engine_sm4_gcm_decrypt(
    cis_crypto_engine_t *engine, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t ciphertext,
    cis_bytes_view_t tag, cis_mut_bytes_t *plaintext, cis_error_t *error)
{
    cis_status_t status;
    if (engine == NULL || engine->sm4_gcm_decrypt == NULL ||
        key.data == NULL || (key.len != 16U && key.len != 32U) ||
        nonce.data == NULL || nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        (aad.data == NULL && aad.len != 0U) ||
        (ciphertext.data == NULL && ciphertext.len != 0U) ||
        tag.data == NULL || tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
        plaintext == NULL || plaintext->data == NULL ||
        plaintext->capacity < ciphertext.len) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sm4_gcm.decrypt.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    plaintext->len = 0U;
    status = engine->sm4_gcm_decrypt(engine->context, key, nonce, aad, ciphertext,
                                     tag, plaintext, error);
    if (status != CIS_OK) {
        memset(plaintext->data, 0, plaintext->capacity);
        plaintext->len = 0U;
    }
    return status;
}

/* 使用 SM2 公钥封装 DEK；输出由调用方提供足够大的缓冲区。 */
cis_status_t cis_crypto_engine_sm2_wrap(
    cis_crypto_engine_t *engine, cis_bytes_view_t public_der,
    cis_bytes_view_t plaintext, cis_mut_bytes_t *wrapped, cis_error_t *error)
{
    if (engine == NULL || engine->sm2_wrap == NULL ||
        public_der.data == NULL || public_der.len == 0U ||
        plaintext.data == NULL || plaintext.len == 0U ||
        wrapped == NULL || wrapped->data == NULL || wrapped->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sm2.wrap.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    wrapped->len = 0U;
    return engine->sm2_wrap(engine->context, public_der, plaintext, wrapped, error);
}

/* 使用 SM2 私钥解封 DEK；失败时擦除输出缓冲区。 */
cis_status_t cis_crypto_engine_sm2_unwrap(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t wrapped, cis_mut_bytes_t *plaintext, cis_error_t *error)
{
    cis_status_t status;
    if (engine == NULL || engine->sm2_unwrap == NULL ||
        private_der.data == NULL || private_der.len == 0U ||
        wrapped.data == NULL || wrapped.len == 0U ||
        plaintext == NULL || plaintext->data == NULL || plaintext->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.sm2.unwrap.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    plaintext->len = 0U;
    status = engine->sm2_unwrap(engine->context, private_der, wrapped, plaintext, error);
    if (status != CIS_OK) {
        memset(plaintext->data, 0, plaintext->capacity);
        plaintext->len = 0U;
    }
    return status;
}
