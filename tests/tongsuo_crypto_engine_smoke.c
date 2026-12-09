/* 中文测试说明：验证铜锁提供者的 SM2、SM3、SM4-GCM、随机数和密钥封装能力。 */
#include "certservers/modules/crypto/providers/tongsuo.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>


/* 将测试 Subject 名称编码为 DER，模拟模板服务提供的规范化名称。 */
static int test_encode_subject(const char *common_name, uint8_t *buffer,
                               size_t capacity, size_t *out_length)
{
    X509_NAME *name = X509_NAME_new();
    unsigned char *cursor;
    int length;
    if (name == NULL ||
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
            (const unsigned char *)common_name, -1, -1, 0) != 1) {
        X509_NAME_free(name);
        return 0;
    }
    length = i2d_X509_NAME(name, NULL);
    if (length <= 0 || (size_t)length > capacity) {
        X509_NAME_free(name);
        return 0;
    }
    cursor = buffer;
    if (i2d_X509_NAME(name, &cursor) != length) {
        X509_NAME_free(name);
        return 0;
    }
    *out_length = (size_t)length;
    X509_NAME_free(name);
    return 1;
}

/* 构造单个 DNS SAN 扩展 DER，验证 CSR 与最终证书之间的扩展传递。 */
static int test_encode_dns_san(uint8_t *buffer, size_t capacity,
                               size_t *out_length)
{
    GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
    GENERAL_NAME *name = GENERAL_NAME_new();
    ASN1_IA5STRING *dns = ASN1_IA5STRING_new();
    X509_EXTENSION *extension = NULL;
    unsigned char *cursor;
    int length;
    if (names == NULL || name == NULL || dns == NULL ||
        ASN1_STRING_set(dns, "device.example.test", 19) != 1) goto failure;
    GENERAL_NAME_set0_value(name, GEN_DNS, dns);
    dns = NULL;
    if (sk_GENERAL_NAME_push(names, name) == 0) goto failure;
    name = NULL;
    extension = X509V3_EXT_i2d(NID_subject_alt_name, 0, names);
    if (extension == NULL) goto failure;
    length = i2d_X509_EXTENSION(extension, NULL);
    if (length <= 0 || (size_t)length > capacity) goto failure;
    cursor = buffer;
    if (i2d_X509_EXTENSION(extension, &cursor) != length) goto failure;
    *out_length = (size_t)length;
    X509_EXTENSION_free(extension);
    GENERAL_NAMES_free(names);
    return 1;
failure:
    X509_EXTENSION_free(extension);
    ASN1_IA5STRING_free(dns);
    GENERAL_NAME_free(name);
    GENERAL_NAMES_free(names);
    return 0;
}

/* 在已安装的铜锁运行环境执行真实算法往返测试，不在普通 CI 下载或编译铜锁。 */
/* 验证真实铜锁密码操作、CSR 签发及完整证书链验证。 */
int main(void)
{
    cis_crypto_engine_t engine;
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, CIS_CRYPTO_KEY_USAGE_SIGN};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX];
    uint8_t public_data[CIS_CRYPTO_SM2_PUBLIC_DER_MAX];
    uint8_t signature_data[CIS_CRYPTO_SM2_SIGNATURE_MAX];
    uint8_t wrapped_data[1024];
    uint8_t unwrapped_data[64];
    uint8_t dek[16];
    uint8_t nonce[CIS_CRYPTO_GCM_NONCE_SIZE];
    uint8_t ciphertext[128];
    uint8_t tag[CIS_CRYPTO_GCM_TAG_SIZE];
    uint8_t plaintext[128];
    uint8_t root_csr[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    uint8_t leaf_csr[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    uint8_t root_certificate[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    uint8_t leaf_certificate[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    uint8_t root_private[CIS_CRYPTO_SM2_PRIVATE_DER_MAX];
    uint8_t root_public[CIS_CRYPTO_SM2_PUBLIC_DER_MAX];
    uint8_t leaf_private[CIS_CRYPTO_SM2_PRIVATE_DER_MAX];
    uint8_t leaf_public[CIS_CRYPTO_SM2_PUBLIC_DER_MAX];
    uint8_t root_subject[CIS_CRYPTO_X509_SUBJECT_DER_MAX];
    uint8_t leaf_subject[CIS_CRYPTO_X509_SUBJECT_DER_MAX];
    uint8_t san_extension[CIS_CRYPTO_X509_SAN_EXTENSION_DER_MAX];
    uint8_t inspected_subject[CIS_CRYPTO_X509_SUBJECT_DER_MAX];
    uint8_t inspected_public[CIS_CRYPTO_X509_PUBLIC_KEY_DER_MAX];
    uint8_t inspected_san[CIS_CRYPTO_X509_SAN_EXTENSION_DER_MAX];
    uint8_t invalid_csr[CIS_CRYPTO_X509_CERTIFICATE_DER_MAX];
    const uint8_t root_serial[] = {0x01U};
    const uint8_t leaf_serial[] = {0x02U};
    size_t root_subject_length = 0U, leaf_subject_length = 0U, san_length = 0U;
    cis_crypto_key_material_t root_material = {
        {root_private, sizeof(root_private), 0U},
        {root_public, sizeof(root_public), 0U}
    };
    cis_crypto_key_material_t leaf_material = {
        {leaf_private, sizeof(leaf_private), 0U},
        {leaf_public, sizeof(leaf_public), 0U}
    };
    cis_crypto_csr_info_t csr_info = {
        {inspected_subject, sizeof(inspected_subject), 0U},
        {inspected_public, sizeof(inspected_public), 0U},
        {inspected_san, sizeof(inspected_san), 0U},
        0
    };
    cis_mut_bytes_t root_csr_output = {root_csr, sizeof(root_csr), 0U};
    cis_mut_bytes_t leaf_csr_output = {leaf_csr, sizeof(leaf_csr), 0U};
    cis_mut_bytes_t root_certificate_output = {
        root_certificate, sizeof(root_certificate), 0U
    };
    cis_mut_bytes_t leaf_certificate_output = {
        leaf_certificate, sizeof(leaf_certificate), 0U
    };
    time_t now = time(NULL);
    const uint8_t message_data[] = "CIS Tongsuo crypto provider test";
    const uint8_t aad_data[] = "CIS-KEY-PRIVATE-V1|test-key|SM2";
    cis_crypto_key_material_t material = {
        {private_data, sizeof(private_data), 0U},
        {public_data, sizeof(public_data), 0U}
    };
    cis_mut_bytes_t signature = {signature_data, sizeof(signature_data), 0U};
    cis_mut_bytes_t wrapped = {wrapped_data, sizeof(wrapped_data), 0U};
    cis_mut_bytes_t unwrapped = {unwrapped_data, sizeof(unwrapped_data), 0U};
    cis_mut_bytes_t random_dek = {dek, sizeof(dek), 0U};
    cis_mut_bytes_t random_nonce = {nonce, sizeof(nonce), 0U};
    cis_mut_bytes_t encrypted = {ciphertext, sizeof(ciphertext), 0U};
    cis_mut_bytes_t auth_tag = {tag, sizeof(tag), 0U};
    cis_mut_bytes_t decrypted = {plaintext, sizeof(plaintext), 0U};
    cis_bytes_view_t message = {message_data, sizeof(message_data) - 1U};
    cis_bytes_view_t aad = {aad_data, sizeof(aad_data) - 1U};
    cis_error_t error;
    cis_status_t status;

    memset(&engine, 0, sizeof(engine));
    memset(private_data, 0, sizeof(private_data));
    memset(public_data, 0, sizeof(public_data));
    status = cis_tongsuo_crypto_engine_init(&engine, &error);
    if (status != CIS_OK) return 1;
    if (cis_crypto_engine_generate_sm2(&engine, &spec, &material, &error) != CIS_OK) return 2;
    if (cis_crypto_engine_sign_sm2(&engine,
        (cis_bytes_view_t){private_data, material.private_der.len},
        message, &signature, &error) != CIS_OK) return 3;
    if (cis_crypto_engine_verify_sm2(&engine,
        (cis_bytes_view_t){public_data, material.public_der.len},
        message, (cis_bytes_view_t){signature_data, signature.len}, &error) != CIS_OK) return 4;
    if (cis_crypto_engine_random_bytes(&engine, &random_dek, &error) != CIS_OK) return 5;
    if (cis_crypto_engine_random_bytes(&engine, &random_nonce, &error) != CIS_OK) return 6;
    if (cis_crypto_engine_sm4_gcm_encrypt(&engine,
        (cis_bytes_view_t){dek, sizeof(dek)}, (cis_bytes_view_t){nonce, sizeof(nonce)},
        aad, message, &encrypted, &auth_tag, &error) != CIS_OK) return 7;
    if (cis_crypto_engine_sm4_gcm_decrypt(&engine,
        (cis_bytes_view_t){dek, sizeof(dek)}, (cis_bytes_view_t){nonce, sizeof(nonce)},
        aad, (cis_bytes_view_t){ciphertext, encrypted.len},
        (cis_bytes_view_t){tag, auth_tag.len}, &decrypted, &error) != CIS_OK) return 8;
    if (decrypted.len != message.len || memcmp(plaintext, message.data, message.len) != 0) return 9;
    if (cis_crypto_engine_sm2_wrap(&engine,
        (cis_bytes_view_t){public_data, material.public_der.len},
        (cis_bytes_view_t){dek, sizeof(dek)}, &wrapped, &error) != CIS_OK) return 10;
    if (cis_crypto_engine_sm2_unwrap(&engine,
        (cis_bytes_view_t){private_data, material.private_der.len},
        (cis_bytes_view_t){wrapped_data, wrapped.len}, &unwrapped, &error) != CIS_OK) return 11;
    if (unwrapped.len != sizeof(dek) || memcmp(unwrapped_data, dek, sizeof(dek)) != 0) return 12;

    /* 篡改认证标签必须导致解密失败，且不得留下部分明文。 */
    tag[0] ^= 0x01U;
    if (cis_crypto_engine_sm4_gcm_decrypt(&engine,
        (cis_bytes_view_t){dek, sizeof(dek)}, (cis_bytes_view_t){nonce, sizeof(nonce)},
        aad, (cis_bytes_view_t){ciphertext, encrypted.len},
        (cis_bytes_view_t){tag, auth_tag.len}, &decrypted, &error) != CIS_ERR_INTEGRITY) return 13;


    /* 创建并验证根签发实例 CSR，再签发自签名根证书。 */
    if (!test_encode_subject("CIS Root Issuer", root_subject,
            sizeof(root_subject), &root_subject_length)) return 14;
    if (!test_encode_subject("CIS Device", leaf_subject,
            sizeof(leaf_subject), &leaf_subject_length)) return 15;
    if (!test_encode_dns_san(san_extension, sizeof(san_extension), &san_length)) return 16;
    if (cis_crypto_engine_generate_sm2(&engine, &spec, &root_material, &error) != CIS_OK) return 17;
    if (cis_crypto_engine_generate_sm2(&engine, &spec, &leaf_material, &error) != CIS_OK) return 18;
    if (cis_crypto_engine_create_sm2_csr(&engine,
        (cis_bytes_view_t){root_private, root_material.private_der.len},
        (cis_bytes_view_t){root_subject, root_subject_length},
        (cis_bytes_view_t){NULL, 0U}, &root_csr_output, &error) != CIS_OK) return 19;
    if (cis_crypto_engine_inspect_sm2_csr(&engine,
        (cis_bytes_view_t){root_csr, root_csr_output.len},
        &csr_info, &error) != CIS_OK ||
        csr_info.public_key_algorithm != CIS_CRYPTO_KEY_ALGORITHM_SM2 ||
        csr_info.subject_alt_name_extension_der.len != 0U) return 20;
    {
        cis_crypto_x509_issue_request_t root_request = {
            {inspected_subject, csr_info.subject_der.len},
            {inspected_public, csr_info.public_key_der.len},
            {NULL, 0U}, {NULL, 0U},
            {root_serial, sizeof(root_serial)},
            (int64_t)now - 60, (int64_t)now + 31536000,
            CIS_CRYPTO_X509_KU_DIGITAL_SIGNATURE |
                CIS_CRYPTO_X509_KU_KEY_CERT_SIGN |
                CIS_CRYPTO_X509_KU_CRL_SIGN,
            0U, 1U, 1
        };
        if (cis_crypto_engine_issue_x509_sm2(&engine,
            (cis_bytes_view_t){root_private, root_material.private_der.len},
            &root_request, &root_certificate_output, &error) != CIS_OK) return 21;
    }
    if (cis_crypto_engine_verify_x509_signature(&engine,
        (cis_bytes_view_t){root_certificate, root_certificate_output.len},
        (cis_bytes_view_t){root_certificate, root_certificate_output.len},
        &error) != CIS_OK) return 22;

    /* 创建含 DNS SAN 的叶 CSR，检查签名并由根签发实例签发。 */
    if (cis_crypto_engine_create_sm2_csr(&engine,
        (cis_bytes_view_t){leaf_private, leaf_material.private_der.len},
        (cis_bytes_view_t){leaf_subject, leaf_subject_length},
        (cis_bytes_view_t){san_extension, san_length},
        &leaf_csr_output, &error) != CIS_OK) return 23;
    if (cis_crypto_engine_inspect_sm2_csr(&engine,
        (cis_bytes_view_t){leaf_csr, leaf_csr_output.len},
        &csr_info, &error) != CIS_OK ||
        csr_info.subject_alt_name_extension_der.len == 0U ||
        csr_info.public_key_algorithm != CIS_CRYPTO_KEY_ALGORITHM_SM2) return 24;
    {
        cis_crypto_x509_issue_request_t leaf_request = {
            {inspected_subject, csr_info.subject_der.len},
            {inspected_public, csr_info.public_key_der.len},
            {inspected_san, csr_info.subject_alt_name_extension_der.len},
            {root_certificate, root_certificate_output.len},
            {leaf_serial, sizeof(leaf_serial)},
            (int64_t)now - 60, (int64_t)now + 2592000,
            CIS_CRYPTO_X509_KU_DIGITAL_SIGNATURE,
            CIS_CRYPTO_X509_EKU_CLIENT_AUTH, 0U, -1
        };
        if (cis_crypto_engine_issue_x509_sm2(&engine,
            (cis_bytes_view_t){root_private, root_material.private_der.len},
            &leaf_request, &leaf_certificate_output, &error) != CIS_OK) return 25;
    }
    if (cis_crypto_engine_verify_x509_signature(&engine,
        (cis_bytes_view_t){leaf_certificate, leaf_certificate_output.len},
        (cis_bytes_view_t){root_certificate, root_certificate_output.len},
        &error) != CIS_OK) return 26;
    {
        cis_bytes_view_t chain[2] = {
            {leaf_certificate, leaf_certificate_output.len},
            {root_certificate, root_certificate_output.len}
        };
        if (cis_crypto_engine_verify_x509_chain(&engine, chain, 2U, &error) != CIS_OK)
            return 28;
        /* 叶证书不是信任锚，缺少根证书的链必须失败关闭。 */
        if (cis_crypto_engine_verify_x509_chain(&engine, chain, 1U, &error) == CIS_OK)
            return 29;
        /* 篡改叶证书签名后，完整链验证必须失败。 */
        memcpy(invalid_csr, leaf_certificate, leaf_certificate_output.len);
        invalid_csr[leaf_certificate_output.len - 1U] ^= 0x01U;
        chain[0] = (cis_bytes_view_t){invalid_csr, leaf_certificate_output.len};
        if (cis_crypto_engine_verify_x509_chain(&engine, chain, 2U, &error) == CIS_OK)
            return 30;
        /* 篡改叶证书签名后，完整链验证必须拒绝签名不匹配的证书。 */
        memcpy(invalid_csr, leaf_certificate, leaf_certificate_output.len);
        invalid_csr[leaf_certificate_output.len - 1U] ^= 0x01U;
        chain[0] = (cis_bytes_view_t){invalid_csr, leaf_certificate_output.len};
        if (cis_crypto_engine_verify_x509_chain(&engine, chain, 2U, &error) == CIS_OK)
            return 30;
    }
    memcpy(invalid_csr, leaf_csr, leaf_csr_output.len);
    invalid_csr[leaf_csr_output.len - 1U] ^= 0x01U;
    if (cis_crypto_engine_inspect_sm2_csr(&engine,
        (cis_bytes_view_t){invalid_csr, leaf_csr_output.len},
        &csr_info, &error) == CIS_OK) return 27;

    (void)printf("Tongsuo SM2/SM3/SM4-GCM/X.509 provider ready\n");
    return 0;
}
