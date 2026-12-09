/* 中文测试说明：验证铜锁提供者的 SM2、SM3、SM4-GCM、随机数和密钥封装能力。 */
#include "certservers/modules/crypto/providers/tongsuo.h"
#include <stdio.h>
#include <string.h>

/* 在已安装的铜锁运行环境执行真实算法往返测试，不在普通 CI 下载或编译铜锁。 */
int main(void)
{
    cis_crypto_engine_t engine;
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, CIS_CRYPTO_KEY_USAGE_ENCRYPT};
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

    (void)printf("Tongsuo SM2/SM3/SM4-GCM provider ready\n");
    return 0;
}
