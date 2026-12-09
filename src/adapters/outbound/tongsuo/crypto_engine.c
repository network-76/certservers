/* 中文模块说明：铜锁软件密码提供者，实现 SM2 密钥生成及 SM2/SM3 签名验签。 */
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include "x509.h"
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bn.h>
#include <openssl/objects.h>
#include <time.h>

/* 将底层密码库错误映射为稳定 CIS 错误键，不返回内部错误栈。 */
static void tongsuo_engine_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 生成 SM2 密钥对并导出 DER；私钥 DER 只能交给受控密钥存储立即加密。 */
static cis_status_t tongsuo_generate_sm2(
    void *context, const cis_crypto_key_spec_t *spec,
    cis_crypto_key_material_t *out_key, cis_error_t *error)
{
    EVP_PKEY_CTX *key_context = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *private_cursor;
    unsigned char *public_cursor;
    int private_length;
    int public_length;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    if (spec == NULL || spec->algorithm != CIS_CRYPTO_KEY_ALGORITHM_SM2 ||
        out_key == NULL || out_key->private_der.data == NULL ||
        out_key->public_der.data == NULL) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.tongsuo.generate.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    key_context = EVP_PKEY_CTX_new_from_name(NULL, "SM2", NULL);
    if (key_context == NULL || EVP_PKEY_keygen_init(key_context) <= 0 ||
        EVP_PKEY_keygen(key_context, &key) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_keygen_failed");
        goto cleanup;
    }
    private_length = i2d_PrivateKey(key, NULL);
    public_length = i2d_PUBKEY(key, NULL);
    if (private_length <= 0 || public_length <= 0 ||
        (size_t)private_length > out_key->private_der.capacity ||
        (size_t)public_length > out_key->public_der.capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.key_buffer_too_small");
        goto cleanup;
    }
    private_cursor = out_key->private_der.data;
    public_cursor = out_key->public_der.data;
    if (i2d_PrivateKey(key, &private_cursor) != private_length ||
        i2d_PUBKEY(key, &public_cursor) != public_length) {
        tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.key_export_failed");
        goto cleanup;
    }
    out_key->private_der.len = (size_t)private_length;
    out_key->public_der.len = (size_t)public_length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(out_key->private_der.data, out_key->private_der.capacity);
        OPENSSL_cleanse(out_key->public_der.data, out_key->public_der.capacity);
        out_key->private_der.len = 0U;
        out_key->public_der.len = 0U;
    }
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(key_context);
    ERR_clear_error();
    return status;
}

/* 解析私钥 DER 并使用 SM3 摘要执行 SM2 签名。 */
static cis_status_t tongsuo_sign_sm2(
    void *context, cis_bytes_view_t private_der, cis_bytes_view_t message,
    cis_mut_bytes_t *out_signature, cis_error_t *error)
{
    const unsigned char *cursor = private_der.data;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *digest_context = NULL;
    size_t signature_length = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    key = d2i_AutoPrivateKey(NULL, &cursor, (long)private_der.len);
    if (key == NULL || cursor != private_der.data + private_der.len) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.private_key_invalid");
        goto cleanup;
    }
    digest_context = EVP_MD_CTX_new();
    if (digest_context == NULL) {
        status = CIS_ERR_RESOURCE_EXHAUSTED;
        tongsuo_engine_error(error, status, "crypto.tongsuo.digest_context_failed");
        goto cleanup;
    }
    if (EVP_DigestSignInit(digest_context, NULL, EVP_sm3(), NULL, key) <= 0 ||
        EVP_DigestSignUpdate(digest_context, message.data, message.len) <= 0 ||
        EVP_DigestSignFinal(digest_context, NULL, &signature_length) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sign_failed");
        goto cleanup;
    }
    if (signature_length > out_signature->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.signature_buffer_too_small");
        goto cleanup;
    }
    if (EVP_DigestSignFinal(digest_context, out_signature->data, &signature_length) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sign_failed");
        goto cleanup;
    }
    out_signature->len = signature_length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(out_signature->data, out_signature->capacity);
        out_signature->len = 0U;
    }
    EVP_MD_CTX_free(digest_context);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return status;
}

/* 解析 SM2 公钥并验证 SM2/SM3 签名。 */
static cis_status_t tongsuo_verify_sm2(
    void *context, cis_bytes_view_t public_der, cis_bytes_view_t message,
    cis_bytes_view_t signature, cis_error_t *error)
{
    const unsigned char *cursor = public_der.data;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *digest_context = NULL;
    int result;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    key = d2i_PUBKEY(NULL, &cursor, (long)public_der.len);
    if (key == NULL || cursor != public_der.data + public_der.len) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.public_key_invalid");
        goto cleanup;
    }
    digest_context = EVP_MD_CTX_new();
    if (digest_context == NULL) {
        status = CIS_ERR_RESOURCE_EXHAUSTED;
        tongsuo_engine_error(error, status, "crypto.tongsuo.digest_context_failed");
        goto cleanup;
    }
    if (EVP_DigestVerifyInit(digest_context, NULL, EVP_sm3(), NULL, key) <= 0 ||
        EVP_DigestVerifyUpdate(digest_context, message.data, message.len) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.verify_failed");
        goto cleanup;
    }
    result = EVP_DigestVerifyFinal(digest_context, signature.data, signature.len);
    if (result == 1) {
        status = CIS_OK;
        tongsuo_engine_error(error, CIS_OK, "ok");
    } else {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.signature_mismatch");
    }
cleanup:
    EVP_MD_CTX_free(digest_context);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return status;
}



/* 使用铜锁 SM3 计算摘要，失败时清理输出缓冲区。 */
static cis_status_t tongsuo_sm3_digest(void *context, cis_bytes_view_t input,
                                       cis_mut_bytes_t *digest, cis_error_t *error)
{
    unsigned int length = 0U;
    (void)context;
    if (EVP_Digest(input.data, input.len, digest->data, &length, EVP_sm3(), NULL) != 1 ||
        length != 32U) {
        OPENSSL_cleanse(digest->data, digest->capacity);
        digest->len = 0U;
        tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.sm3_failed");
        ERR_clear_error();
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    digest->len = (size_t)length;
    tongsuo_engine_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 使用铜锁随机数发生器填充输出缓冲区。 */
static cis_status_t tongsuo_random_bytes(void *context, cis_mut_bytes_t *output,
                                         cis_error_t *error)
{
    (void)context;
    if (output->capacity > (size_t)INT_MAX ||
        RAND_bytes(output->data, (int)output->capacity) != 1) {
        tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.random_failed");
        ERR_clear_error();
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    output->len = output->capacity;
    tongsuo_engine_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 执行 SM4-GCM 认证加密；密钥固定 128 位，nonce 12 字节，标签 16 字节。 */
static cis_status_t tongsuo_sm4_gcm_encrypt(
    void *context, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t plaintext,
    cis_mut_bytes_t *ciphertext, cis_mut_bytes_t *tag, cis_error_t *error)
{
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int produced = 0;
    int final_length = 0;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    if (key.len != 16U || nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        plaintext.len > (size_t)INT_MAX || aad.len > (size_t)INT_MAX) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.sm4_gcm.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    cipher = EVP_CIPHER_fetch(NULL, "SM4-GCM", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || ctx == NULL ||
        EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce.len, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key.data, nonce.data) != 1 ||
        (aad.len != 0U && EVP_EncryptUpdate(ctx, NULL, &produced,
                                            aad.data, (int)aad.len) != 1) ||
        (plaintext.len != 0U &&
         EVP_EncryptUpdate(ctx, ciphertext->data, &produced,
                           plaintext.data, (int)plaintext.len) != 1) ||
        EVP_EncryptFinal_ex(ctx, ciphertext->data + produced, &final_length) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)CIS_CRYPTO_GCM_TAG_SIZE,
                            tag->data) != 1) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm4_gcm_encrypt_failed");
        goto cleanup;
    }
    ciphertext->len = (size_t)(produced + final_length);
    tag->len = CIS_CRYPTO_GCM_TAG_SIZE;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(ciphertext->data, ciphertext->capacity);
        OPENSSL_cleanse(tag->data, tag->capacity);
        ciphertext->len = 0U;
        tag->len = 0U;
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    return status;
}

/* 执行 SM4-GCM 认证解密；认证失败绝不返回部分明文。 */
static cis_status_t tongsuo_sm4_gcm_decrypt(
    void *context, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t ciphertext,
    cis_bytes_view_t tag, cis_mut_bytes_t *plaintext, cis_error_t *error)
{
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    int produced = 0;
    int final_length = 0;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    if (key.len != 16U || nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
        ciphertext.len > (size_t)INT_MAX || aad.len > (size_t)INT_MAX) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.sm4_gcm.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    cipher = EVP_CIPHER_fetch(NULL, "SM4-GCM", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || ctx == NULL ||
        EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)nonce.len, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key.data, nonce.data) != 1 ||
        (aad.len != 0U && EVP_DecryptUpdate(ctx, NULL, &produced,
                                            aad.data, (int)aad.len) != 1) ||
        (ciphertext.len != 0U &&
         EVP_DecryptUpdate(ctx, plaintext->data, &produced,
                           ciphertext.data, (int)ciphertext.len) != 1) ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag.len,
                            (void *)tag.data) != 1) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm4_gcm_decrypt_failed");
        goto cleanup;
    }
    if (EVP_DecryptFinal_ex(ctx, plaintext->data + produced, &final_length) != 1) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm4_gcm_authentication_failed");
        goto cleanup;
    }
    plaintext->len = (size_t)(produced + final_length);
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(plaintext->data, plaintext->capacity);
        plaintext->len = 0U;
    }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    ERR_clear_error();
    return status;
}

/* 使用 SM2 公钥封装短期 DEK；输出容量不足时不写入密文。 */
static cis_status_t tongsuo_sm2_wrap(
    void *context, cis_bytes_view_t public_der, cis_bytes_view_t plaintext,
    cis_mut_bytes_t *wrapped, cis_error_t *error)
{
    const unsigned char *cursor = public_der.data;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t length = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    key = d2i_PUBKEY(NULL, &cursor, (long)public_der.len);
    ctx = key == NULL ? NULL : EVP_PKEY_CTX_new(key, NULL);
    if (key == NULL || cursor != public_der.data + public_der.len ||
        ctx == NULL || EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_encrypt(ctx, NULL, &length, plaintext.data, plaintext.len) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_wrap_failed");
        goto cleanup;
    }
    if (length > wrapped->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_wrap_buffer_small");
        goto cleanup;
    }
    if (EVP_PKEY_encrypt(ctx, wrapped->data, &length,
                         plaintext.data, plaintext.len) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_wrap_failed");
        goto cleanup;
    }
    wrapped->len = length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(wrapped->data, wrapped->capacity);
        wrapped->len = 0U;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return status;
}

/* 使用 SM2 私钥解封 DEK；私钥只在当前调用的受控内存中使用。 */
static cis_status_t tongsuo_sm2_unwrap(
    void *context, cis_bytes_view_t private_der, cis_bytes_view_t wrapped,
    cis_mut_bytes_t *plaintext, cis_error_t *error)
{
    const unsigned char *cursor = private_der.data;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t length = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    key = d2i_AutoPrivateKey(NULL, &cursor, (long)private_der.len);
    ctx = key == NULL ? NULL : EVP_PKEY_CTX_new(key, NULL);
    if (key == NULL || cursor != private_der.data + private_der.len ||
        ctx == NULL || EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_decrypt(ctx, NULL, &length, wrapped.data, wrapped.len) <= 0) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_unwrap_failed");
        goto cleanup;
    }
    if (length > plaintext->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_unwrap_buffer_small");
        goto cleanup;
    }
    if (EVP_PKEY_decrypt(ctx, plaintext->data, &length,
                         wrapped.data, wrapped.len) <= 0) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.sm2_unwrap_failed");
        goto cleanup;
    }
    plaintext->len = length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(plaintext->data, plaintext->capacity);
        plaintext->len = 0U;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return status;
}



/* 初始化铜锁软件密码提供者的函数表；当前提供者不拥有额外上下文。 */
cis_status_t cis_tongsuo_crypto_engine_init(cis_crypto_engine_t *engine, cis_error_t *error)
{
    if (engine == NULL) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT, "crypto.tongsuo.engine.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(engine, 0, sizeof(*engine));
    engine->generate_sm2 = tongsuo_generate_sm2;
    engine->sign_sm2 = tongsuo_sign_sm2;
    engine->verify_sm2 = tongsuo_verify_sm2;
    engine->sm3_digest = tongsuo_sm3_digest;
    engine->random_bytes = tongsuo_random_bytes;
    engine->sm4_gcm_encrypt = tongsuo_sm4_gcm_encrypt;
    engine->sm4_gcm_decrypt = tongsuo_sm4_gcm_decrypt;
    engine->sm2_wrap = tongsuo_sm2_wrap;
    engine->sm2_unwrap = tongsuo_sm2_unwrap;
    engine->create_sm2_csr = cis_tongsuo_create_sm2_csr;
    engine->inspect_sm2_csr = cis_tongsuo_inspect_sm2_csr;
    engine->issue_x509_sm2 = cis_tongsuo_issue_x509_sm2;
    engine->verify_x509_signature = cis_tongsuo_verify_x509_signature;
    engine->verify_x509_chain = cis_tongsuo_verify_x509_chain;
    tongsuo_engine_error(error, CIS_OK, "ok");
    return CIS_OK;
}
