/* 中文接口说明：密码服务的非持久化 SM2 密钥操作端口；不暴露第三方密码库类型。 */
#ifndef CERTSERVERS_MODULES_CRYPTO_PORTS_CRYPTO_ENGINE_H
#define CERTSERVERS_MODULES_CRYPTO_PORTS_CRYPTO_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_CRYPTO_SM2_PRIVATE_DER_MAX 4096U
#define CIS_CRYPTO_SM2_PUBLIC_DER_MAX 1024U
#define CIS_CRYPTO_SM2_SIGNATURE_MAX 256U
#define CIS_CRYPTO_GCM_NONCE_SIZE 12U
#define CIS_CRYPTO_GCM_TAG_SIZE 16U
#define CIS_CRYPTO_X509_CERTIFICATE_DER_MAX 16384U
#define CIS_CRYPTO_X509_SUBJECT_DER_MAX 2048U
#define CIS_CRYPTO_X509_PUBLIC_KEY_DER_MAX 1024U
#define CIS_CRYPTO_X509_SAN_EXTENSION_DER_MAX 2048U

/* 密钥算法标识；持久化时保存稳定枚举值，不保存第三方算法名称。 */
typedef enum {
    CIS_CRYPTO_KEY_ALGORITHM_SM2 = 1
} cis_crypto_key_algorithm_t;

/* 密钥用途标识；签名与加密用途必须分开授权。 */
typedef enum {
    CIS_CRYPTO_KEY_USAGE_SIGN = 1,
    CIS_CRYPTO_KEY_USAGE_ENCRYPT = 2
} cis_crypto_key_usage_t;

/* 密钥生成策略；首期仅接受 SM2，具体参数由密码提供者固定执行。 */
typedef struct {
    cis_crypto_key_algorithm_t algorithm;
    cis_crypto_key_usage_t usage;
} cis_crypto_key_spec_t;

/* 软件密钥生成结果；私钥 DER 由调用方负责立即加密保护和安全清理。 */
typedef struct {
    cis_mut_bytes_t private_der;
    cis_mut_bytes_t public_der;
} cis_crypto_key_material_t;


/* X.509 密钥用途位；位值对应 RFC 5280 Key Usage 的 ASN.1 BIT STRING 位序。 */
typedef enum {
    CIS_CRYPTO_X509_KU_DIGITAL_SIGNATURE = 1U << 0,
    CIS_CRYPTO_X509_KU_CONTENT_COMMITMENT = 1U << 1,
    CIS_CRYPTO_X509_KU_KEY_ENCIPHERMENT = 1U << 2,
    CIS_CRYPTO_X509_KU_DATA_ENCIPHERMENT = 1U << 3,
    CIS_CRYPTO_X509_KU_KEY_AGREEMENT = 1U << 4,
    CIS_CRYPTO_X509_KU_KEY_CERT_SIGN = 1U << 5,
    CIS_CRYPTO_X509_KU_CRL_SIGN = 1U << 6
} cis_crypto_x509_key_usage_t;

/* X.509 扩展密钥用途位；由签发配置明确选择，不从 CSR 请求直接继承。 */
typedef enum {
    CIS_CRYPTO_X509_EKU_SERVER_AUTH = 1U << 0,
    CIS_CRYPTO_X509_EKU_CLIENT_AUTH = 1U << 1,
    CIS_CRYPTO_X509_EKU_CODE_SIGNING = 1U << 2,
    CIS_CRYPTO_X509_EKU_EMAIL_PROTECTION = 1U << 3,
    CIS_CRYPTO_X509_EKU_TIME_STAMPING = 1U << 4,
    CIS_CRYPTO_X509_EKU_OCSP_SIGNING = 1U << 5
} cis_crypto_x509_extended_key_usage_t;

/* 已验证 CSR 的规范化输出；所有输出缓冲区由调用方提供。 */
typedef struct {
    cis_mut_bytes_t subject_der;
    cis_mut_bytes_t public_key_der;
    cis_mut_bytes_t subject_alt_name_extension_der;
    cis_crypto_key_algorithm_t public_key_algorithm;
} cis_crypto_csr_info_t;

/* X.509 v3 证书签发请求；issuer_private_der 作为独立参数传入，不进入普通请求结构。 */
typedef struct {
    cis_bytes_view_t subject_der;
    cis_bytes_view_t public_key_der;
    cis_bytes_view_t subject_alt_name_extension_der;
    cis_bytes_view_t issuer_certificate_der;
    cis_bytes_view_t serial_number;
    int64_t not_before_unix;
    int64_t not_after_unix;
    uint32_t key_usage_flags;
    uint32_t extended_key_usage_flags;
    uint8_t is_ca;
    int32_t path_length;
} cis_crypto_x509_issue_request_t;

/* 密码提供者统一接口；硬件提供者可在后续通过不透明引用替代私钥 DER。 */
typedef struct cis_crypto_engine {
    void *context;
    cis_status_t (*generate_sm2)(
        void *context, const cis_crypto_key_spec_t *spec,
        cis_crypto_key_material_t *out_key, cis_error_t *error);
    cis_status_t (*sign_sm2)(
        void *context, cis_bytes_view_t private_der,
        cis_bytes_view_t message, cis_mut_bytes_t *out_signature,
        cis_error_t *error);
    cis_status_t (*verify_sm2)(
        void *context, cis_bytes_view_t public_der,
        cis_bytes_view_t message, cis_bytes_view_t signature,
        cis_error_t *error);
    cis_status_t (*sm3_digest)(void *context, cis_bytes_view_t input,
                               cis_mut_bytes_t *digest, cis_error_t *error);
    cis_status_t (*random_bytes)(void *context, cis_mut_bytes_t *output,
                                 cis_error_t *error);
    cis_status_t (*sm4_gcm_encrypt)(
        void *context, cis_bytes_view_t key, cis_bytes_view_t nonce,
        cis_bytes_view_t aad, cis_bytes_view_t plaintext,
        cis_mut_bytes_t *ciphertext, cis_mut_bytes_t *tag, cis_error_t *error);
    cis_status_t (*sm4_gcm_decrypt)(
        void *context, cis_bytes_view_t key, cis_bytes_view_t nonce,
        cis_bytes_view_t aad, cis_bytes_view_t ciphertext,
        cis_bytes_view_t tag, cis_mut_bytes_t *plaintext, cis_error_t *error);
    cis_status_t (*sm2_wrap)(
        void *context, cis_bytes_view_t public_der, cis_bytes_view_t plaintext,
        cis_mut_bytes_t *wrapped, cis_error_t *error);
    cis_status_t (*sm2_unwrap)(
        void *context, cis_bytes_view_t private_der, cis_bytes_view_t wrapped,
        cis_mut_bytes_t *plaintext, cis_error_t *error);
    cis_status_t (*create_sm2_csr)(
        void *context, cis_bytes_view_t private_der, cis_bytes_view_t subject_der,
        cis_bytes_view_t subject_alt_name_extension_der,
        cis_mut_bytes_t *csr_der, cis_error_t *error);
    cis_status_t (*inspect_sm2_csr)(
        void *context, cis_bytes_view_t csr_der, cis_crypto_csr_info_t *out_info,
        cis_error_t *error);
    cis_status_t (*issue_x509_sm2)(
        void *context, cis_bytes_view_t issuer_private_der,
        const cis_crypto_x509_issue_request_t *request,
        cis_mut_bytes_t *certificate_der, cis_error_t *error);
    cis_status_t (*verify_x509_signature)(
        void *context, cis_bytes_view_t certificate_der,
        cis_bytes_view_t issuer_certificate_der, cis_error_t *error);
    cis_status_t (*verify_x509_chain)(
        void *context, const cis_bytes_view_t *chain_der, size_t chain_count,
        cis_error_t *error);
    void (*destroy)(void *context);
} cis_crypto_engine_t;

/* 计算 SM3 摘要；输出缓冲区至少 32 字节。 */
cis_status_t cis_crypto_engine_sm3_digest(cis_crypto_engine_t *engine,
                                           cis_bytes_view_t input,
                                           cis_mut_bytes_t *digest,
                                           cis_error_t *error);

/* 生成密码学安全随机字节；输出缓冲区由调用方提供。 */
cis_status_t cis_crypto_engine_random_bytes(cis_crypto_engine_t *engine,
                                             cis_mut_bytes_t *output,
                                             cis_error_t *error);

/* 使用 SM4-GCM 加密；nonce 固定 12 字节，认证标签固定 16 字节。 */
cis_status_t cis_crypto_engine_sm4_gcm_encrypt(
    cis_crypto_engine_t *engine, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t plaintext,
    cis_mut_bytes_t *ciphertext, cis_mut_bytes_t *tag, cis_error_t *error);

/* 验证认证标签后解密；认证失败时清除输出缓冲区并返回完整性错误。 */
cis_status_t cis_crypto_engine_sm4_gcm_decrypt(
    cis_crypto_engine_t *engine, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t ciphertext,
    cis_bytes_view_t tag, cis_mut_bytes_t *plaintext, cis_error_t *error);

/* 使用 SM2 公钥封装独立数据加密密钥。 */
cis_status_t cis_crypto_engine_sm2_wrap(
    cis_crypto_engine_t *engine, cis_bytes_view_t public_der,
    cis_bytes_view_t plaintext, cis_mut_bytes_t *wrapped, cis_error_t *error);

/* 使用受控解封的 SM2 私钥解封数据加密密钥。 */
cis_status_t cis_crypto_engine_sm2_unwrap(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t wrapped, cis_mut_bytes_t *plaintext, cis_error_t *error);

/* 使用指定密码提供者生成密钥；所有输出缓冲区由调用方提供。 */
cis_status_t cis_crypto_engine_generate_sm2(
    cis_crypto_engine_t *engine, const cis_crypto_key_spec_t *spec,
    cis_crypto_key_material_t *out_key, cis_error_t *error);

/* 使用受保护后解密到内存的私钥 DER 对消息进行 SM2/SM3 签名。 */
cis_status_t cis_crypto_engine_sign_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t message, cis_mut_bytes_t *out_signature,
    cis_error_t *error);

/* 使用 SM2 公钥验证签名；签名不匹配返回完整性错误。 */
cis_status_t cis_crypto_engine_verify_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t public_der,
    cis_bytes_view_t message, cis_bytes_view_t signature,
    cis_error_t *error);


/* 使用 SM2 私钥创建 CSR；Subject 和 SAN 扩展由已校验的模板/签发配置提供。 */
cis_status_t cis_crypto_engine_create_sm2_csr(
    cis_crypto_engine_t *engine, cis_bytes_view_t private_der,
    cis_bytes_view_t subject_der, cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error);
/* 严格解析并验证 CSR 签名，提取 Subject、SM2 公钥和 SAN 扩展 DER。 */
cis_status_t cis_crypto_engine_inspect_sm2_csr(
    cis_crypto_engine_t *engine, cis_bytes_view_t csr_der,
    cis_crypto_csr_info_t *out_info, cis_error_t *error);
/* 使用指定签发者 SM2 私钥生成 X.509 v3 证书；issuer 为空时只允许匹配公钥的自签名证书。 */
cis_status_t cis_crypto_engine_issue_x509_sm2(
    cis_crypto_engine_t *engine, cis_bytes_view_t issuer_private_der,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error);
/* 验证完整叶到根证书链；检查签名、有效期、BasicConstraints、KeyUsage 和路径长度。 */
cis_status_t cis_crypto_engine_verify_x509_chain(
    cis_crypto_engine_t *engine, const cis_bytes_view_t *chain_der,
    size_t chain_count, cis_error_t *error);
/* 验证证书签名与指定签发者证书匹配；可用于单条链路核对。 */
cis_status_t cis_crypto_engine_verify_x509_signature(
    cis_crypto_engine_t *engine, cis_bytes_view_t certificate_der,
    cis_bytes_view_t issuer_certificate_der, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
