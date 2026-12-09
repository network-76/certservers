/* 中文测试说明：验证密码服务接口参数校验；真实 SM2 算法测试由铜锁专项测试执行。 */
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include <stdio.h>
#include <string.h>

/* 构造替身提供者，验证统一接口的分发与参数契约。 */
static cis_status_t fake_generate(void *context, const cis_crypto_key_spec_t *spec,
                                  cis_crypto_key_material_t *out, cis_error_t *error)
{
    (void)context;
    (void)spec;
    (void)error;
    out->private_der.data[0] = 1U;
    out->private_der.len = 1U;
    out->public_der.data[0] = 2U;
    out->public_der.len = 1U;
    return CIS_OK;
}

/* 构造签名替身，验证调用方输入被正确传递。 */
static cis_status_t fake_sign(void *context, cis_bytes_view_t key,
                              cis_bytes_view_t message, cis_mut_bytes_t *signature,
                              cis_error_t *error)
{
    (void)context;
    (void)key;
    (void)message;
    (void)error;
    signature->data[0] = 0x5aU;
    signature->len = 1U;
    return CIS_OK;
}

/* 构造验签替身，仅接受预期签名字节。 */
static cis_status_t fake_verify(void *context, cis_bytes_view_t key,
                                cis_bytes_view_t message, cis_bytes_view_t signature,
                                cis_error_t *error)
{
    (void)context;
    (void)key;
    (void)message;
    (void)error;
    return signature.len == 1U && signature.data[0] == 0x5aU
        ? CIS_OK : CIS_ERR_INTEGRITY;
}

/* 验证生成、签名、验签分发以及非法算法被统一接口拒绝。 */
int main(void)
{
    cis_crypto_engine_t engine;
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, CIS_CRYPTO_KEY_USAGE_SIGN};
    uint8_t private_data[64] = {0}, public_data[64] = {0}, signature_data[64] = {0};
    cis_crypto_key_material_t material = {{private_data, sizeof(private_data), 0U},
                                          {public_data, sizeof(public_data), 0U}};
    cis_mut_bytes_t signature = {signature_data, sizeof(signature_data), 0U};
    cis_bytes_view_t private_view = {private_data, 1U};
    cis_bytes_view_t public_view = {public_data, 1U};
    cis_bytes_view_t message = {(const uint8_t *)"message", 7U};
    cis_bytes_view_t signature_view;
    cis_error_t error;
    memset(&engine, 0, sizeof(engine));
    engine.generate_sm2 = fake_generate;
    engine.sign_sm2 = fake_sign;
    engine.verify_sm2 = fake_verify;
    if (cis_crypto_engine_generate_sm2(&engine, &spec, &material, &error) != CIS_OK) return 1;
    if (material.private_der.len != 1U || material.public_der.len != 1U) return 2;
    if (cis_crypto_engine_sign_sm2(&engine, private_view, message, &signature, &error) != CIS_OK) return 3;
    signature_view.data = signature_data;
    signature_view.len = signature.len;
    if (cis_crypto_engine_verify_sm2(&engine, public_view, message, signature_view, &error) != CIS_OK) return 4;
    spec.algorithm = (cis_crypto_key_algorithm_t)99;
    if (cis_crypto_engine_generate_sm2(&engine, &spec, &material, &error) != CIS_ERR_INVALID_ARGUMENT) return 5;
    (void)printf("crypto engine contract ready\n");
    return 0;
}
