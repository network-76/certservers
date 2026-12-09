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
