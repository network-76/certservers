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

#ifdef __cplusplus
}
#endif
#endif
