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


/* 使用密码提供者创建 SM2 CSR；Subject/SAN DER 由上层模板策略生成。 */
cis_status_t cis_crypto_engine_create_sm2_csr(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t subject_der, cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error)
{
    if (engine == NULL || engine->create_sm2_csr == NULL ||
        private_der.data == NULL || private_der.len == 0U ||
        subject_der.data == NULL || subject_der.len == 0U ||
        (subject_alt_name_extension_der.data == NULL &&
         subject_alt_name_extension_der.len != 0U) ||
        csr_der == NULL || csr_der->data == NULL || csr_der->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "crypto.csr.create.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    csr_der->len = 0U;
    return engine->create_sm2_csr(engine->context, private_der, subject_der,
        subject_alt_name_extension_der, csr_der, error);
}

/* 验证 CSR 自签名并提取 Subject、公钥和 SAN；输出长度由提供者设置。 */
cis_status_t cis_crypto_engine_inspect_sm2_csr(
    cis_crypto_engine_t *engine, cis_bytes_view_t csr_der,
    cis_crypto_csr_info_t *out_info, cis_error_t *error)
{
    if (engine == NULL || engine->inspect_sm2_csr == NULL ||
        csr_der.data == NULL || csr_der.len == 0U ||
        out_info == NULL || out_info->subject_der.data == NULL ||
        out_info->subject_der.capacity == 0U ||
        out_info->public_key_der.data == NULL ||
        out_info->public_key_der.capacity == 0U ||
        out_info->subject_alt_name_extension_der.data == NULL ||
        out_info->subject_alt_name_extension_der.capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "crypto.csr.inspect.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    out_info->subject_der.len = 0U;
    out_info->public_key_der.len = 0U;
    out_info->subject_alt_name_extension_der.len = 0U;
    out_info->public_key_algorithm = 0;
    return engine->inspect_sm2_csr(engine->context, csr_der, out_info, error);
}

/* 校验 X.509 v3 签发参数后调用密码提供者；序列号采用非空大端正整数。 */
cis_status_t cis_crypto_engine_issue_x509_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t issuer_private_der,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error)
{
    const uint32_t key_usage_allowed =
        CIS_CRYPTO_X509_KU_DIGITAL_SIGNATURE |
        CIS_CRYPTO_X509_KU_CONTENT_COMMITMENT |
        CIS_CRYPTO_X509_KU_KEY_ENCIPHERMENT |
        CIS_CRYPTO_X509_KU_DATA_ENCIPHERMENT |
        CIS_CRYPTO_X509_KU_KEY_AGREEMENT |
        CIS_CRYPTO_X509_KU_KEY_CERT_SIGN |
        CIS_CRYPTO_X509_KU_CRL_SIGN;
    const uint32_t eku_allowed =
        CIS_CRYPTO_X509_EKU_SERVER_AUTH |
        CIS_CRYPTO_X509_EKU_CLIENT_AUTH |
        CIS_CRYPTO_X509_EKU_CODE_SIGNING |
        CIS_CRYPTO_X509_EKU_EMAIL_PROTECTION |
        CIS_CRYPTO_X509_EKU_TIME_STAMPING |
        CIS_CRYPTO_X509_EKU_OCSP_SIGNING;
    if (engine == NULL || engine->issue_x509_sm2 == NULL ||
        issuer_private_der.data == NULL || issuer_private_der.len == 0U ||
        request == NULL || request->subject_der.data == NULL ||
        request->subject_der.len == 0U ||
        request->public_key_der.data == NULL || request->public_key_der.len == 0U ||
        (request->subject_alt_name_extension_der.data == NULL &&
         request->subject_alt_name_extension_der.len != 0U) ||
        (request->issuer_certificate_der.data == NULL &&
         request->issuer_certificate_der.len != 0U) ||
        request->serial_number.data == NULL || request->serial_number.len == 0U ||
        request->serial_number.len > 20U ||
        request->subject_der.len > CIS_CRYPTO_X509_SUBJECT_DER_MAX ||
        request->public_key_der.len > CIS_CRYPTO_X509_PUBLIC_KEY_DER_MAX ||
        request->subject_alt_name_extension_der.len >
            CIS_CRYPTO_X509_SAN_EXTENSION_DER_MAX ||
        request->key_usage_flags == 0U ||
        request->not_before_unix <= 0 ||
        request->not_after_unix <= request->not_before_unix ||
        (request->key_usage_flags & ~key_usage_allowed) != 0U ||
        (request->extended_key_usage_flags & ~eku_allowed) != 0U ||
        request->is_ca > 1U || request->path_length < -1 ||
        (request->is_ca == 0U &&
         (request->path_length != -1 ||
          (request->key_usage_flags & CIS_CRYPTO_X509_KU_KEY_CERT_SIGN) != 0U)) ||
        (request->is_ca != 0U &&
         (request->key_usage_flags & CIS_CRYPTO_X509_KU_KEY_CERT_SIGN) == 0U) ||
        certificate_der == NULL || certificate_der->data == NULL ||
        certificate_der->capacity == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "crypto.x509.issue.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    certificate_der->len = 0U;
    return engine->issue_x509_sm2(engine->context, issuer_private_der,
                                  request, certificate_der, error);
}

/* 验证叶证书由指定签发者证书签名；信任链和用途策略由上层校验。 */
cis_status_t cis_crypto_engine_verify_x509_signature(
    cis_crypto_engine_t *engine, cis_bytes_view_t certificate_der,
    cis_bytes_view_t issuer_certificate_der, cis_error_t *error)
{
    if (engine == NULL || engine->verify_x509_signature == NULL ||
        certificate_der.data == NULL || certificate_der.len == 0U ||
        issuer_certificate_der.data == NULL || issuer_certificate_der.len == 0U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "crypto.x509.verify.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return engine->verify_x509_signature(engine->context, certificate_der,
                                         issuer_certificate_der, error);
}


/* 验证叶到根的完整证书链；最多接受 16 张证书并由提供者执行信任校验。 */
cis_status_t cis_crypto_engine_verify_x509_chain(
    cis_crypto_engine_t *engine, const cis_bytes_view_t *chain_der,
    size_t chain_count, cis_error_t *error)
{
    size_t i;
    if (engine == NULL || engine->verify_x509_chain == NULL ||
        chain_der == NULL || chain_count == 0U || chain_count > 16U) {
        crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "crypto.x509.chain.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; i < chain_count; ++i) {
        if (chain_der[i].data == NULL || chain_der[i].len == 0U ||
            chain_der[i].len > CIS_CRYPTO_X509_CERTIFICATE_DER_MAX) {
            crypto_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "crypto.x509.chain.der_invalid");
            return CIS_ERR_INVALID_ARGUMENT;
        }
    }
    return engine->verify_x509_chain(engine->context, chain_der,
                                     chain_count, error);
}
