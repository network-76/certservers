/* 中文模块说明：铜锁 X.509/CSR 适配；仅处理经过应用层策略校验的 DER 输入。 */
#include "x509.h"
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#include <openssl/bn.h>
#include <openssl/objects.h>

/* 将 X.509 底层错误映射为稳定 CIS 错误键，不返回内部错误栈。 */
static void tongsuo_x509_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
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
cis_status_t cis_tongsuo_inspect_sm2_csr(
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
        tongsuo_x509_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.csr.inspect_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    request = d2i_X509_REQ(NULL, &cursor, (long)csr_der.len);
    if (request == NULL || cursor != csr_der.data + csr_der.len) {
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.der_invalid");
        goto cleanup;
    }
    public_key = X509_REQ_get_pubkey(request);
    if (!tongsuo_is_sm2_key(public_key) ||
        X509_REQ_verify(request, public_key) != 1) {
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.signature_invalid");
        goto cleanup;
    }
    signature_nid = X509_REQ_get_signature_nid(request);
    if (OBJ_find_sigid_algs(signature_nid, &digest_nid, &key_nid) != 1 ||
        digest_nid != NID_sm3) {
        status = CIS_ERR_UNSUPPORTED;
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.signature_algorithm_unsupported");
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
                tongsuo_x509_error(error, status, "crypto.tongsuo.csr.san_invalid");
                goto cleanup;
            }
            san_extension = extension;
        } else if (X509_EXTENSION_get_critical(extension) != 0) {
            status = CIS_ERR_UNSUPPORTED;
            tongsuo_x509_error(error, status,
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
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.output_buffer_small");
        goto cleanup;
    }
    subject_cursor = out_info->subject_der.data;
    public_cursor = out_info->public_key_der.data;
    if (i2d_X509_NAME(X509_REQ_get_subject_name(request), &subject_cursor) != subject_length ||
        i2d_PUBKEY(public_key, &public_cursor) != public_length) {
        tongsuo_x509_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.csr.export_failed");
        goto cleanup;
    }
    out_info->subject_der.len = (size_t)subject_length;
    out_info->public_key_der.len = (size_t)public_length;
    if (san_extension != NULL) {
        san_cursor = out_info->subject_alt_name_extension_der.data;
        if (i2d_X509_EXTENSION(san_extension, &san_cursor) != san_length) {
            tongsuo_x509_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                                 "crypto.tongsuo.csr.san_export_failed");
            goto cleanup;
        }
        out_info->subject_alt_name_extension_der.len = (size_t)san_length;
    } else {
        out_info->subject_alt_name_extension_der.len = 0U;
    }
    out_info->public_key_algorithm = CIS_CRYPTO_KEY_ALGORITHM_SM2;
    status = CIS_OK;
    tongsuo_x509_error(error, CIS_OK, "ok");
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
cis_status_t cis_tongsuo_create_sm2_csr(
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
        tongsuo_x509_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "crypto.tongsuo.csr.create_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    private_key = d2i_AutoPrivateKey(NULL, &private_cursor, (long)private_der.len);
    subject = d2i_X509_NAME(NULL, &subject_cursor, (long)subject_der.len);
    if (!tongsuo_is_sm2_key(private_key) ||
        private_cursor != private_der.data + private_der.len ||
        subject == NULL || subject_cursor != subject_der.data + subject_der.len) {
        status = CIS_ERR_INTEGRITY;
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.input_der_invalid");
        goto cleanup;
    }
    if (san_der.len != 0U) {
        san_extension = d2i_X509_EXTENSION(NULL, &san_cursor, (long)san_der.len);
        if (san_extension == NULL || san_cursor != san_der.data + san_der.len ||
            !tongsuo_validate_san_extension(san_extension)) {
            status = CIS_ERR_INTEGRITY;
            tongsuo_x509_error(error, status, "crypto.tongsuo.csr.san_invalid");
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
            tongsuo_x509_error(error, CIS_ERR_RESOURCE_EXHAUSTED,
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
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.create_failed");
        goto cleanup;
    }
    encoded_length = i2d_X509_REQ(request, NULL);
    if (encoded_length <= 0 || (size_t)encoded_length > csr_der->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_x509_error(error, status, "crypto.tongsuo.csr.buffer_small");
        goto cleanup;
    }
    output_cursor = csr_der->data;
    if (i2d_X509_REQ(request, &output_cursor) != encoded_length) {
        tongsuo_x509_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                             "crypto.tongsuo.csr.export_failed");
        goto cleanup;
    }
    csr_der->len = (size_t)encoded_length;
    status = CIS_OK;
    tongsuo_x509_error(error, CIS_OK, "ok");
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
            tongsuo_x509_error(error, status, "crypto.tongsuo.x509.san_invalid");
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
    tongsuo_x509_error(error, CIS_OK, "ok");
cleanup:
    X509_EXTENSION_free(extension);
    BASIC_CONSTRAINTS_free(constraints);
    ASN1_BIT_STRING_free(key_usage);
    sk_ASN1_OBJECT_pop_free(extended_usage, ASN1_OBJECT_free);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.extensions_failed");
    return status;
}

/* 使用 SM2 私钥签发 X.509 v3 证书；只复制已验证 CSR 的 Subject/SAN。 */
cis_status_t cis_tongsuo_issue_x509_sm2(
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
        tongsuo_x509_error(error, CIS_ERR_INVALID_ARGUMENT,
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
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.key_or_name_invalid");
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
            tongsuo_x509_error(error, status, "crypto.tongsuo.x509.issuer_not_valid");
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
                tongsuo_x509_error(error, status,
                                     "crypto.tongsuo.x509.issuer_key_usage_invalid");
                goto cleanup;
            }
            ASN1_BIT_STRING_free(issuer_usage);
        }
    } else {
        if (EVP_PKEY_eq(issuer_key, subject_key) != 1) {
            status = CIS_ERR_PERMISSION_DENIED;
            tongsuo_x509_error(error, status, "crypto.tongsuo.x509.self_sign_key_mismatch");
            goto cleanup;
        }
    }
    serial_bn = BN_bin2bn(request->serial_number.data,
                          (int)request->serial_number.len, NULL);
    if (serial_bn == NULL || BN_is_zero(serial_bn) || BN_num_bits(serial_bn) > 159) {
        status = CIS_ERR_INVALID_ARGUMENT;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.serial_invalid");
        goto cleanup;
    }
    serial = BN_to_ASN1_INTEGER(serial_bn, NULL);
    if (serial == NULL) goto cleanup;
    not_before = (time_t)request->not_before_unix;
    not_after = (time_t)request->not_after_unix;
    if ((int64_t)not_before != request->not_before_unix ||
        (int64_t)not_after != request->not_after_unix) {
        status = CIS_ERR_INVALID_ARGUMENT;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.time_out_of_range");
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
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.fields_failed");
        goto cleanup;
    }
    status = tongsuo_add_certificate_extensions(certificate, issuer_certificate,
                                                request, error);
    if (status != CIS_OK) goto cleanup;
    if (X509_sign(certificate, issuer_key, EVP_sm3()) <= 0) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.sign_failed");
        goto cleanup;
    }
    encoded_length = i2d_X509(certificate, NULL);
    if (encoded_length <= 0 || (size_t)encoded_length > certificate_der->capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.output_buffer_small");
        goto cleanup;
    }
    output_cursor = certificate_der->data;
    if (i2d_X509(certificate, &output_cursor) != encoded_length) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.export_failed");
        goto cleanup;
    }
    certificate_der->len = (size_t)encoded_length;
    status = CIS_OK;
    tongsuo_x509_error(error, CIS_OK, "ok");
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
cis_status_t cis_tongsuo_verify_x509_signature(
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
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.chain_link_invalid");
        goto cleanup;
    }
    issuer_usage = (ASN1_BIT_STRING *)X509_get_ext_d2i(issuer, NID_key_usage, NULL, NULL);
    if (issuer_usage == NULL || ASN1_BIT_STRING_get_bit(issuer_usage, 5) != 1) {
        status = CIS_ERR_PERMISSION_DENIED;
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.issuer_key_usage_invalid");
        goto cleanup;
    }
    issuer_key = X509_get_pubkey(issuer);
    if (issuer_key == NULL || X509_verify(certificate, issuer_key) != 1) {
        tongsuo_x509_error(error, status, "crypto.tongsuo.x509.signature_invalid");
        goto cleanup;
    }
    status = CIS_OK;
    tongsuo_x509_error(error, CIS_OK, "ok");
cleanup:
    ASN1_BIT_STRING_free(issuer_usage);
    EVP_PKEY_free(issuer_key);
    X509_free(issuer);
    X509_free(certificate);
    ERR_clear_error();
    return status;
}


/* 使用铜锁验证完整叶到根证书链；由 X509_STORE 检查签名、有效期和约束。 */
cis_status_t cis_tongsuo_verify_x509_chain(
    void *context, const cis_bytes_view_t *chain_der, size_t chain_count,
    cis_error_t *error)
{
    X509 *certificates[16] = {0};
    STACK_OF(X509) *untrusted = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *verify_context = NULL;
    EVP_PKEY *root_key = NULL;
    ASN1_BIT_STRING *root_usage = NULL;
    size_t i;
    cis_status_t status = CIS_ERR_INTEGRITY;
    (void)context;
    if (chain_der == NULL || chain_count == 0U || chain_count > 16U) {
        tongsuo_x509_error(error, CIS_ERR_INVALID_ARGUMENT,
                           "crypto.tongsuo.x509.chain_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; i < chain_count; ++i) {
        const unsigned char *cursor;
        if (chain_der[i].data == NULL || chain_der[i].len == 0U ||
            chain_der[i].len > (size_t)LONG_MAX) {
            status = CIS_ERR_INVALID_ARGUMENT;
            tongsuo_x509_error(error, status,
                               "crypto.tongsuo.x509.chain_der_invalid");
            goto cleanup;
        }
        cursor = chain_der[i].data;
        certificates[i] = d2i_X509(NULL, &cursor, (long)chain_der[i].len);
        if (certificates[i] == NULL ||
            cursor != chain_der[i].data + chain_der[i].len) {
            tongsuo_x509_error(error, status,
                               "crypto.tongsuo.x509.chain_der_invalid");
            goto cleanup;
        }
    }
    /* 根证书必须自签名且具备 CA 与 keyCertSign 能力，避免把任意叶证书当信任锚。 */
    root_key = X509_get_pubkey(certificates[chain_count - 1U]);
    root_usage = (ASN1_BIT_STRING *)X509_get_ext_d2i(
        certificates[chain_count - 1U], NID_key_usage, NULL, NULL);
    if (X509_NAME_cmp(X509_get_subject_name(certificates[chain_count - 1U]),
                      X509_get_issuer_name(certificates[chain_count - 1U])) != 0 ||
        X509_check_ca(certificates[chain_count - 1U]) <= 0 ||
        root_usage == NULL || ASN1_BIT_STRING_get_bit(root_usage, 5) != 1 ||
        root_key == NULL ||
        X509_verify(certificates[chain_count - 1U], root_key) != 1) {
        status = CIS_ERR_PERMISSION_DENIED;
        tongsuo_x509_error(error, status,
                           "crypto.tongsuo.x509.root_trust_anchor_invalid");
        goto cleanup;
    }
    store = X509_STORE_new();
    verify_context = X509_STORE_CTX_new();
    untrusted = sk_X509_new_null();
    if (store == NULL || verify_context == NULL || untrusted == NULL ||
        X509_STORE_add_cert(store, certificates[chain_count - 1U]) != 1) {
        status = CIS_ERR_RESOURCE_EXHAUSTED;
        tongsuo_x509_error(error, status,
                           "crypto.tongsuo.x509.chain_context_failed");
        goto cleanup;
    }
    for (i = 1U; i + 1U < chain_count; ++i) {
        if (sk_X509_push(untrusted, certificates[i]) == 0) {
            status = CIS_ERR_RESOURCE_EXHAUSTED;
            tongsuo_x509_error(error, status,
                               "crypto.tongsuo.x509.chain_stack_failed");
            goto cleanup;
        }
    }
    if (X509_STORE_CTX_init(verify_context, store, certificates[0], untrusted) != 1 ||
        X509_verify_cert(verify_context) != 1) {
        tongsuo_x509_error(error, status,
                           "crypto.tongsuo.x509.chain_validation_failed");
        goto cleanup;
    }
    status = CIS_OK;
    tongsuo_x509_error(error, CIS_OK, "ok");
cleanup:
    /* untrusted 栈只借用证书对象，释放栈时不释放证书本身。 */
    sk_X509_free(untrusted);
    X509_STORE_CTX_free(verify_context);
    X509_STORE_free(store);
    ASN1_BIT_STRING_free(root_usage);
    EVP_PKEY_free(root_key);
    for (i = 0U; i < chain_count && i < 16U; ++i)
        X509_free(certificates[i]);
    ERR_clear_error();
    return status;
}
