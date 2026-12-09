/* 中文模块说明：铜锁软件密码提供者，实现 SM2 密钥生成及 SM2/SM3 签名验签。 */
#include "certservers/modules/crypto/ports/crypto_engine.h"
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



/* 判断公钥是否为本阶段允许的 SM2 算法。 */
static int tongsuo_is_sm2_key(EVP_PKEY *key)
{
    return key != NULL && EVP_PKEY_is_a(key, "SM2") == 1;
}

/* 校验 CSR 的 SAN 扩展结构；仅允许 DNS、IP、邮箱和 URI 类型。 */
static int tongsuo_validate_san_extension(X509_EXTENSION *extension)
{
    GENERAL_NAMES *names;
    int i, count;
    if (extension == NULL ||
        OBJ_obj2nid(X509_EXTENSION_get_object(extension)) != NID_subject_alt_name)
        return 0;
    names = (GENERAL_NAMES *)X509V3_EXT_d2i(extension);
    if (names == NULL) return 0;
    count = sk_GENERAL_NAME_num(names);
    if (count <= 0 || count > 64) {
        GENERAL_NAMES_free(names);
        return 0;
    }
    for (i = 0; i < count; ++i) {
        GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        ASN1_STRING *value = NULL;
        int length;
        if (name == NULL) {
            GENERAL_NAMES_free(names);
            return 0;
        }
        switch (name->type) {
        case GEN_DNS: value = name->d.dNSName; break;
        case GEN_EMAIL: value = name->d.rfc822Name; break;
        case GEN_URI: value = name->d.uniformResourceIdentifier; break;
        case GEN_IPADD:
            value = name->d.iPAddress;
            break;
        default:
            GENERAL_NAMES_free(names);
            return 0;
        }
        if (value == NULL) {
            GENERAL_NAMES_free(names);
            return 0;
        }
        length = ASN1_STRING_length(value);
        if (length <= 0 || length > 2048 ||
            (name->type == GEN_DNS && length > 253) ||
            (name->type != GEN_IPADD &&
             memchr(ASN1_STRING_get0_data(value), 0, (size_t)length) != NULL) ||
            (name->type == GEN_IPADD && length != 4 && length != 16)) {
            GENERAL_NAMES_free(names);
            return 0;
        }
    }
    GENERAL_NAMES_free(names);
    return 1;
}

/* 将 CSR DER 严格解析为 Subject、公钥和经过结构校验的 SAN 扩展。 */
static cis_status_t tongsuo_inspect_sm2_csr(
    void *context, cis_bytes_view_t csr_der, cis_crypto_csr_info_t *out_info,
    cis_error_t *error)
{
    const unsigned char *cursor = csr_der.data;
    X509_REQ *request = NULL;
    EVP_PKEY *public_key = NULL;
    STACK_OF(X509_EXTENSION) *extensions = NULL;
    X509_EXTENSION *san_extension = NULL;
    unsigned char *subject_cursor;
    unsigned char *public_cursor;
    unsigned char *san_cursor;
    int subject_length, public_length, san_length = 0;
    int i, count, signature_nid, digest_nid = NID_undef, key_nid = NID_undef;
    cis_status_t status = CIS_ERR_INTEGRITY;
    (void)context;
    if (csr_der.data == NULL || csr_der.len == 0U ||
        csr_der.len > (size_t)LONG_MAX || out_info == NULL) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.csr.inspect_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    request = d2i_X509_REQ(NULL, &cursor, (long)csr_der.len);
    if (request == NULL || cursor != csr_der.data + csr_der.len) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.der_invalid");
        goto cleanup;
    }
    public_key = X509_REQ_get_pubkey(request);
    if (!tongsuo_is_sm2_key(public_key) ||
        X509_REQ_verify(request, public_key) != 1) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.signature_invalid");
        goto cleanup;
    }
    signature_nid = X509_REQ_get_signature_nid(request);
    if (OBJ_find_sigid_algs(signature_nid, &digest_nid, &key_nid) != 1 ||
        digest_nid != NID_sm3) {
        status = CIS_ERR_UNSUPPORTED;
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.signature_algorithm_unsupported");
        goto cleanup;
    }
    (void)key_nid;
    extensions = X509_REQ_get_extensions(request);
    count = extensions == NULL ? 0 : sk_X509_EXTENSION_num(extensions);
    for (i = 0; i < count; ++i) {
        X509_EXTENSION *extension = sk_X509_EXTENSION_value(extensions, i);
        int nid = OBJ_obj2nid(X509_EXTENSION_get_object(extension));
        if (nid == NID_subject_alt_name) {
            if (san_extension != NULL || !tongsuo_validate_san_extension(extension)) {
                tongsuo_engine_error(error, status, "crypto.tongsuo.csr.san_invalid");
                goto cleanup;
            }
            san_extension = extension;
        } else if (X509_EXTENSION_get_critical(extension) != 0) {
            status = CIS_ERR_UNSUPPORTED;
            tongsuo_engine_error(error, status,
                                 "crypto.tongsuo.csr.critical_extension_unsupported");
            goto cleanup;
        }
    }
    subject_length = i2d_X509_NAME(X509_REQ_get_subject_name(request), NULL);
    public_length = i2d_PUBKEY(public_key, NULL);
    if (san_extension != NULL) san_length = i2d_X509_EXTENSION(san_extension, NULL);
    if (subject_length <= 0 || public_length <= 0 ||
        (size_t)subject_length > out_info->subject_der.capacity ||
        (size_t)public_length > out_info->public_key_der.capacity ||
        (san_length > 0 &&
         (size_t)san_length > out_info->subject_alt_name_extension_der.capacity)) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.output_buffer_small");
        goto cleanup;
    }
    subject_cursor = out_info->subject_der.data;
    public_cursor = out_info->public_key_der.data;
    if (i2d_X509_NAME(X509_REQ_get_subject_name(request), &subject_cursor) != subject_length ||
        i2d_PUBKEY(public_key, &public_cursor) != public_length) {
        tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.csr.export_failed");
        goto cleanup;
    }
    out_info->subject_der.len = (size_t)subject_length;
    out_info->public_key_der.len = (size_t)public_length;
    if (san_extension != NULL) {
        san_cursor = out_info->subject_alt_name_extension_der.data;
        if (i2d_X509_EXTENSION(san_extension, &san_cursor) != san_length) {
            tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                 "crypto.tongsuo.csr.san_export_failed");
            goto cleanup;
        }
        out_info->subject_alt_name_extension_der.len = (size_t)san_length;
    } else {
        out_info->subject_alt_name_extension_der.len = 0U;
    }
    out_info->public_key_algorithm = CIS_CRYPTO_KEY_ALGORITHM_SM2;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK) {
        OPENSSL_cleanse(out_info->subject_der.data, out_info->subject_der.capacity);
        OPENSSL_cleanse(out_info->public_key_der.data, out_info->public_key_der.capacity);
        OPENSSL_cleanse(out_info->subject_alt_name_extension_der.data,
                        out_info->subject_alt_name_extension_der.capacity);
        out_info->subject_der.len = 0U;
        out_info->public_key_der.len = 0U;
        out_info->subject_alt_name_extension_der.len = 0U;
        out_info->public_key_algorithm = 0;
    }
    sk_X509_EXTENSION_pop_free(extensions, X509_EXTENSION_free);
    EVP_PKEY_free(public_key);
    X509_REQ_free(request);
    ERR_clear_error();
    return status;
}

/* 使用受控 SM2 私钥创建 CSR；只添加调用方提供且已规范化的 SAN 扩展。 */
static cis_status_t tongsuo_create_sm2_csr(
    void *context, cis_bytes_view_t private_der, cis_bytes_view_t subject_der,
    cis_bytes_view_t san_der, cis_mut_bytes_t *csr_der, cis_error_t *error)
{
    const unsigned char *private_cursor = private_der.data;
    const unsigned char *subject_cursor = subject_der.data;
    const unsigned char *san_cursor = san_der.data;
    EVP_PKEY *private_key = NULL;
    X509_NAME *subject = NULL;
    X509_EXTENSION *san_extension = NULL;
    STACK_OF(X509_EXTENSION) *request_extensions = NULL;
    X509_REQ *request = NULL;
    unsigned char *output_cursor;
    int encoded_length;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    if (private_der.data == NULL || private_der.len == 0U ||
        private_der.len > (size_t)LONG_MAX ||
        subject_der.data == NULL || subject_der.len == 0U ||
        subject_der.len > (size_t)LONG_MAX ||
        (san_der.data == NULL && san_der.len != 0U) ||
        san_der.len > (size_t)LONG_MAX || csr_der == NULL ||
        csr_der->data == NULL || csr_der->capacity == 0U) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.csr.create_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    private_key = d2i_AutoPrivateKey(NULL, &private_cursor, (long)private_der.len);
    subject = d2i_X509_NAME(NULL, &subject_cursor, (long)subject_der.len);
    if (!tongsuo_is_sm2_key(private_key) ||
        private_cursor != private_der.data + private_der.len ||
        subject == NULL || subject_cursor != subject_der.data + subject_der.len) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.input_der_invalid");
        goto cleanup;
    }
    if (san_der.len != 0U) {
        san_extension = d2i_X509_EXTENSION(NULL, &san_cursor, (long)san_der.len);
        if (san_extension == NULL || san_cursor != san_der.data + san_der.len ||
            !tongsuo_validate_san_extension(san_extension)) {
            status = CIS_ERR_INTEGRITY;
            tongsuo_engine_error(error, status, "crypto.tongsuo.csr.san_invalid");
            goto cleanup;
        }
    }
    request = X509_REQ_new();
    if (san_extension != NULL) {
        X509_EXTENSION *san_copy;
        request_extensions = sk_X509_EXTENSION_new_null();
        san_copy = X509_EXTENSION_dup(san_extension);
        if (request_extensions == NULL || san_copy == NULL ||
            sk_X509_EXTENSION_push(request_extensions, san_copy) == 0) {
            X509_EXTENSION_free(san_copy);
            tongsuo_engine_error(error, CIS_ERR_RESOURCE_EXHAUSTED,
                                 "crypto.tongsuo.csr.extension_allocation_failed");
            goto cleanup;
        }
    }
    if (request == NULL || X509_REQ_set_version(request, 0L) != 1 ||
        X509_REQ_set_subject_name(request, subject) != 1 ||
        X509_REQ_set_pubkey(request, private_key) != 1 ||
        (request_extensions != NULL &&
         X509_REQ_add_extensions(request, request_extensions) != 1) ||
        X509_REQ_sign(request, private_key, EVP_sm3()) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.create_failed");
        goto cleanup;
    }
    encoded_length = i2d_X509_REQ(request, NULL);
    if (encoded_length <= 0 || (size_t)encoded_length > csr_der->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.csr.buffer_small");
        goto cleanup;
    }
    output_cursor = csr_der->data;
    if (i2d_X509_REQ(request, &output_cursor) != encoded_length) {
        tongsuo_engine_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.csr.export_failed");
        goto cleanup;
    }
    csr_der->len = (size_t)encoded_length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK && csr_der != NULL) {
        OPENSSL_cleanse(csr_der->data, csr_der->capacity);
        csr_der->len = 0U;
    }
    X509_REQ_free(request);
    sk_X509_EXTENSION_pop_free(request_extensions, X509_EXTENSION_free);
    X509_EXTENSION_free(san_extension);
    X509_NAME_free(subject);
    EVP_PKEY_free(private_key);
    ERR_clear_error();
    return status;
}

/* 为证书添加 BasicConstraints、KeyUsage、EKU 和 SAN 等受策略约束的扩展。 */
static cis_status_t tongsuo_add_certificate_extensions(
    X509 *certificate, X509 *issuer_certificate,
    const cis_crypto_x509_issue_request_t *request, cis_error_t *error)
{
    BASIC_CONSTRAINTS *constraints = NULL;
    ASN1_BIT_STRING *key_usage = NULL;
    EXTENDED_KEY_USAGE *extended_usage = NULL;
    X509_EXTENSION *extension = NULL;
    X509V3_CTX extension_context;
    uint32_t bit;
    int i;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    constraints = BASIC_CONSTRAINTS_new();
    key_usage = ASN1_BIT_STRING_new();
    if (constraints == NULL || key_usage == NULL) goto cleanup;
    constraints->ca = request->is_ca != 0U ? 0xff : 0x00;
    if (request->path_length >= 0) {
        constraints->pathlen = ASN1_INTEGER_new();
        if (constraints->pathlen == NULL ||
            ASN1_INTEGER_set(constraints->pathlen, request->path_length) != 1)
            goto cleanup;
    }
    extension = X509V3_EXT_i2d(NID_basic_constraints, 1, constraints);
    if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1)
        goto cleanup;
    X509_EXTENSION_free(extension);
    extension = NULL;
    for (i = 0; i < 7; ++i) {
        bit = 1U << (unsigned int)i;
        if ((request->key_usage_flags & bit) != 0U &&
            ASN1_BIT_STRING_set_bit(key_usage, i, 1) != 1) goto cleanup;
    }
    extension = X509V3_EXT_i2d(NID_key_usage, 1, key_usage);
    if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1)
        goto cleanup;
    X509_EXTENSION_free(extension);
    extension = NULL;
    if (request->extended_key_usage_flags != 0U) {
        static const struct { uint32_t flag; const char *oid; } usages[] = {
            {CIS_CRYPTO_X509_EKU_SERVER_AUTH, "1.3.6.1.5.5.7.3.1"},
            {CIS_CRYPTO_X509_EKU_CLIENT_AUTH, "1.3.6.1.5.5.7.3.2"},
            {CIS_CRYPTO_X509_EKU_CODE_SIGNING, "1.3.6.1.5.5.7.3.3"},
            {CIS_CRYPTO_X509_EKU_EMAIL_PROTECTION, "1.3.6.1.5.5.7.3.4"},
            {CIS_CRYPTO_X509_EKU_TIME_STAMPING, "1.3.6.1.5.5.7.3.8"},
            {CIS_CRYPTO_X509_EKU_OCSP_SIGNING, "1.3.6.1.5.5.7.3.9"}
        };
        extended_usage = sk_ASN1_OBJECT_new_null();
        if (extended_usage == NULL) goto cleanup;
        for (i = 0; i < (int)(sizeof(usages) / sizeof(usages[0])); ++i) {
            ASN1_OBJECT *object;
            if ((request->extended_key_usage_flags & usages[i].flag) == 0U) continue;
            object = OBJ_txt2obj(usages[i].oid, 1);
            if (object == NULL || sk_ASN1_OBJECT_push(extended_usage, object) == 0) {
                ASN1_OBJECT_free(object);
                goto cleanup;
            }
        }
        extension = X509V3_EXT_i2d(NID_ext_key_usage, 0, extended_usage);
        if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1)
            goto cleanup;
        X509_EXTENSION_free(extension);
        extension = NULL;
    }
    if (request->subject_alt_name_extension_der.len != 0U) {
        const unsigned char *san_cursor = request->subject_alt_name_extension_der.data;
        X509_EXTENSION *san = d2i_X509_EXTENSION(NULL, &san_cursor,
            (long)request->subject_alt_name_extension_der.len);
        if (san == NULL ||
            san_cursor != request->subject_alt_name_extension_der.data +
                          request->subject_alt_name_extension_der.len ||
            !tongsuo_validate_san_extension(san) || X509_add_ext(certificate, san, -1) != 1) {
            X509_EXTENSION_free(san);
            status = CIS_ERR_INTEGRITY;
            tongsuo_engine_error(error, status, "crypto.tongsuo.x509.san_invalid");
            goto cleanup;
        }
        X509_EXTENSION_free(san);
    }
    X509V3_set_ctx_nodb(&extension_context);
    X509V3_set_ctx(&extension_context,
        issuer_certificate != NULL ? issuer_certificate : certificate,
        certificate, NULL, NULL, 0);
    extension = X509V3_EXT_conf_nid(NULL, &extension_context,
                                   NID_subject_key_identifier, "hash");
    if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1)
        goto cleanup;
    X509_EXTENSION_free(extension);
    extension = X509V3_EXT_conf_nid(NULL, &extension_context,
                                   NID_authority_key_identifier, "keyid:always");
    if (extension == NULL || X509_add_ext(certificate, extension, -1) != 1)
        goto cleanup;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    X509_EXTENSION_free(extension);
    BASIC_CONSTRAINTS_free(constraints);
    ASN1_BIT_STRING_free(key_usage);
    sk_ASN1_OBJECT_pop_free(extended_usage, ASN1_OBJECT_free);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.extensions_failed");
    return status;
}

/* 使用 SM2 私钥签发 X.509 v3 证书；只复制已验证 CSR 的 Subject/SAN。 */
static cis_status_t tongsuo_issue_x509_sm2(
    void *context, cis_bytes_view_t issuer_private_der,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error)
{
    const unsigned char *key_cursor = issuer_private_der.data;
    const unsigned char *subject_cursor;
    const unsigned char *public_cursor;
    const unsigned char *issuer_cursor = request == NULL ? NULL :
                                         request->issuer_certificate_der.data;
    EVP_PKEY *issuer_key = NULL;
    EVP_PKEY *subject_key = NULL;
    X509 *issuer_certificate = NULL;
    X509 *certificate = NULL;
    X509_NAME *subject = NULL;
    BIGNUM *serial_bn = NULL;
    ASN1_INTEGER *serial = NULL;
    unsigned char *output_cursor;
    int encoded_length;
    time_t not_before, not_after;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    (void)context;
    if (request == NULL || certificate_der == NULL ||
        issuer_private_der.data == NULL || issuer_private_der.len == 0U ||
        issuer_private_der.len > (size_t)LONG_MAX ||
        request->subject_der.data == NULL || request->subject_der.len == 0U ||
        request->subject_der.len > (size_t)LONG_MAX ||
        request->public_key_der.data == NULL || request->public_key_der.len == 0U ||
        request->public_key_der.len > (size_t)LONG_MAX ||
        request->serial_number.data == NULL || request->serial_number.len == 0U ||
        request->serial_number.len > 20U || certificate_der->data == NULL ||
        request->issuer_certificate_der.len > (size_t)LONG_MAX) {
        tongsuo_engine_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.x509.issue_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    issuer_key = d2i_AutoPrivateKey(NULL, &key_cursor, (long)issuer_private_der.len);
    subject_cursor = request->subject_der.data;
    public_cursor = request->public_key_der.data;
    subject = d2i_X509_NAME(NULL, &subject_cursor, (long)request->subject_der.len);
    subject_key = d2i_PUBKEY(NULL, &public_cursor, (long)request->public_key_der.len);
    if (!tongsuo_is_sm2_key(issuer_key) || !tongsuo_is_sm2_key(subject_key) ||
        key_cursor != issuer_private_der.data + issuer_private_der.len ||
        subject_cursor != request->subject_der.data + request->subject_der.len ||
        public_cursor != request->public_key_der.data + request->public_key_der.len) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.key_or_name_invalid");
        goto cleanup;
    }
    if (request->issuer_certificate_der.len != 0U) {
        issuer_certificate = d2i_X509(NULL, &issuer_cursor,
            (long)request->issuer_certificate_der.len);
        if (issuer_certificate == NULL ||
            issuer_cursor != request->issuer_certificate_der.data +
                             request->issuer_certificate_der.len ||
            X509_check_ca(issuer_certificate) <= 0 ||
            X509_check_private_key(issuer_certificate, issuer_key) != 1 ||
            X509_cmp_current_time(X509_get0_notBefore(issuer_certificate)) >= 0 ||
            X509_cmp_current_time(X509_get0_notAfter(issuer_certificate)) <= 0) {
            status = CIS_ERR_PERMISSION_DENIED;
            tongsuo_engine_error(error, status, "crypto.tongsuo.x509.issuer_not_valid");
            goto cleanup;
        }
        {
            ASN1_BIT_STRING *issuer_usage =
                (ASN1_BIT_STRING *)X509_get_ext_d2i(issuer_certificate,
                                                    NID_key_usage, NULL, NULL);
            if (issuer_usage == NULL ||
                ASN1_BIT_STRING_get_bit(issuer_usage, 5) != 1) {
                ASN1_BIT_STRING_free(issuer_usage);
                status = CIS_ERR_PERMISSION_DENIED;
                tongsuo_engine_error(error, status,
                                     "crypto.tongsuo.x509.issuer_key_usage_invalid");
                goto cleanup;
            }
            ASN1_BIT_STRING_free(issuer_usage);
        }
    } else {
        if (EVP_PKEY_eq(issuer_key, subject_key) != 1) {
            status = CIS_ERR_PERMISSION_DENIED;
            tongsuo_engine_error(error, status, "crypto.tongsuo.x509.self_sign_key_mismatch");
            goto cleanup;
        }
    }
    serial_bn = BN_bin2bn(request->serial_number.data,
                          (int)request->serial_number.len, NULL);
    if (serial_bn == NULL || BN_is_zero(serial_bn) || BN_num_bits(serial_bn) > 159) {
        status = CIS_ERR_INVALID_ARGUMENT;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.serial_invalid");
        goto cleanup;
    }
    serial = BN_to_ASN1_INTEGER(serial_bn, NULL);
    if (serial == NULL) goto cleanup;
    not_before = (time_t)request->not_before_unix;
    not_after = (time_t)request->not_after_unix;
    if ((int64_t)not_before != request->not_before_unix ||
        (int64_t)not_after != request->not_after_unix) {
        status = CIS_ERR_INVALID_ARGUMENT;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.time_out_of_range");
        goto cleanup;
    }
    certificate = X509_new();
    if (certificate == NULL || X509_set_version(certificate, 2L) != 1 ||
        X509_set_serialNumber(certificate, serial) != 1 ||
        ASN1_TIME_set(X509_getm_notBefore(certificate), not_before) == NULL ||
        ASN1_TIME_set(X509_getm_notAfter(certificate), not_after) == NULL ||
        X509_set_subject_name(certificate, subject) != 1 ||
        X509_set_issuer_name(certificate,
            issuer_certificate != NULL ? X509_get_subject_name(issuer_certificate) : subject) != 1 ||
        X509_set_pubkey(certificate, subject_key) != 1) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.fields_failed");
        goto cleanup;
    }
    status = tongsuo_add_certificate_extensions(certificate, issuer_certificate,
                                                request, error);
    if (status != CIS_OK) goto cleanup;
    if (X509_sign(certificate, issuer_key, EVP_sm3()) <= 0) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.sign_failed");
        goto cleanup;
    }
    encoded_length = i2d_X509(certificate, NULL);
    if (encoded_length <= 0 || (size_t)encoded_length > certificate_der->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.output_buffer_small");
        goto cleanup;
    }
    output_cursor = certificate_der->data;
    if (i2d_X509(certificate, &output_cursor) != encoded_length) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.export_failed");
        goto cleanup;
    }
    certificate_der->len = (size_t)encoded_length;
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    if (status != CIS_OK && certificate_der != NULL) {
        OPENSSL_cleanse(certificate_der->data, certificate_der->capacity);
        certificate_der->len = 0U;
    }
    EVP_PKEY_free(subject_key);
    EVP_PKEY_free(issuer_key);
    X509_free(issuer_certificate);
    X509_free(certificate);
    X509_NAME_free(subject);
    ASN1_INTEGER_free(serial);
    BN_free(serial_bn);
    ERR_clear_error();
    return status;
}

/* 验证证书签名、签发者名称及签发者证书的 CA/KeyCertSign 能力。 */
static cis_status_t tongsuo_verify_x509_signature(
    void *context, cis_bytes_view_t certificate_der,
    cis_bytes_view_t issuer_certificate_der, cis_error_t *error)
{
    const unsigned char *certificate_cursor = certificate_der.data;
    const unsigned char *issuer_cursor = issuer_certificate_der.data;
    X509 *certificate = NULL;
    X509 *issuer = NULL;
    EVP_PKEY *issuer_key = NULL;
    ASN1_BIT_STRING *issuer_usage = NULL;
    cis_status_t status = CIS_ERR_INTEGRITY;
    (void)context;
    certificate = d2i_X509(NULL, &certificate_cursor, (long)certificate_der.len);
    issuer = d2i_X509(NULL, &issuer_cursor, (long)issuer_certificate_der.len);
    if (certificate == NULL || issuer == NULL ||
        certificate_cursor != certificate_der.data + certificate_der.len ||
        issuer_cursor != issuer_certificate_der.data + issuer_certificate_der.len ||
        X509_NAME_cmp(X509_get_issuer_name(certificate),
                      X509_get_subject_name(issuer)) != 0 ||
        X509_check_ca(issuer) <= 0) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.chain_link_invalid");
        goto cleanup;
    }
    issuer_usage = (ASN1_BIT_STRING *)X509_get_ext_d2i(issuer, NID_key_usage, NULL, NULL);
    if (issuer_usage == NULL || ASN1_BIT_STRING_get_bit(issuer_usage, 5) != 1) {
        status = CIS_ERR_PERMISSION_DENIED;
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.issuer_key_usage_invalid");
        goto cleanup;
    }
    issuer_key = X509_get_pubkey(issuer);
    if (issuer_key == NULL || X509_verify(certificate, issuer_key) != 1) {
        tongsuo_engine_error(error, status, "crypto.tongsuo.x509.signature_invalid");
        goto cleanup;
    }
    status = CIS_OK;
    tongsuo_engine_error(error, CIS_OK, "ok");
cleanup:
    ASN1_BIT_STRING_free(issuer_usage);
    EVP_PKEY_free(issuer_key);
    X509_free(issuer);
    X509_free(certificate);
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
    engine->create_sm2_csr = tongsuo_create_sm2_csr;
    engine->inspect_sm2_csr = tongsuo_inspect_sm2_csr;
    engine->issue_x509_sm2 = tongsuo_issue_x509_sm2;
    engine->verify_x509_signature = tongsuo_verify_x509_signature;
    tongsuo_engine_error(error, CIS_OK, "ok");
    return CIS_OK;
}
