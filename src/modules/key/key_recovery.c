/* 中文模块说明：使用 GF(256) 的 Shamir Secret Sharing 实现 3-of-5 离线恢复。 */
#include "certservers/modules/key/ports/key_recovery.h"
#include <stdio.h>
#include <string.h>

#define CIS_RECOVERY_HEADER_SIZE 24U
#define CIS_RECOVERY_VERSION 1U

/* 执行 GF(256) 乘法；采用固定 8 轮运算，避免数据相关循环次数。 */
static uint8_t recovery_gf_multiply(uint8_t left, uint8_t right)
{
    uint8_t result = 0U;
    unsigned int i;
    for (i = 0U; i < 8U; ++i) {
        uint8_t mask = (uint8_t)(0U - (right & 1U));
        uint8_t high = (uint8_t)(left >> 7U);
        result ^= (uint8_t)(left & mask);
        left = (uint8_t)((left << 1U) ^ (0x1bU & (uint8_t)(0U - high)));
        right >>= 1U;
    }
    return result;
}

/* 通过固定指数 254 计算非零 GF(256) 元素的乘法逆元。 */
static uint8_t recovery_gf_inverse(uint8_t value)
{
    uint8_t result = 1U;
    uint8_t base = value;
    unsigned int exponent = 254U;
    while (exponent != 0U) {
        if ((exponent & 1U) != 0U) result = recovery_gf_multiply(result, base);
        base = recovery_gf_multiply(base, base);
        exponent >>= 1U;
    }
    return result;
}

/* 使用 volatile 写入擦除离线份额和恢复秘密。 */
static void recovery_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置稳定错误，不记录或输出恢复份额内容。 */
static void recovery_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 使用密码服务随机数生成 3-of-5 份额；任何单份或两份均不足以恢复秘密。 */
cis_status_t cis_key_recovery_split(
    cis_crypto_engine_t *engine, cis_bytes_view_t secret,
    cis_key_recovery_share_t shares[CIS_KEY_RECOVERY_SHARE_COUNT],
    cis_error_t *error)
{
    uint8_t coefficients[64];
    uint8_t set_id[16];
    cis_mut_bytes_t random_coefficients = {coefficients, sizeof(coefficients), 0U};
    cis_mut_bytes_t random_set_id = {set_id, sizeof(set_id), 0U};
    size_t i;
    size_t j;
    cis_status_t status;
    if (engine == NULL || secret.data == NULL ||
        (secret.len != 16U && secret.len != 32U) || shares == NULL) {
        recovery_error(error, CIS_ERR_INVALID_ARGUMENT, "key.recovery.split.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(coefficients, 0, sizeof(coefficients));
    memset(set_id, 0, sizeof(set_id));
    status = cis_crypto_engine_random_bytes(engine, &random_coefficients, error);
    if (status == CIS_OK) status = cis_crypto_engine_random_bytes(engine, &random_set_id, error);
    if (status != CIS_OK || random_coefficients.len < secret.len * 2U ||
        random_set_id.len != sizeof(set_id)) {
        recovery_error(error, status == CIS_OK ? CIS_ERR_INTEGRITY : status,
                       "key.recovery.random_failed");
        goto cleanup;
    }
    for (i = 0U; i < CIS_KEY_RECOVERY_SHARE_COUNT; ++i) {
        cis_key_recovery_share_t *share = &shares[i];
        memset(share, 0, sizeof(*share));
        memcpy(share->data, "CISR", 4U);
        share->data[4] = CIS_RECOVERY_VERSION;
        share->data[5] = (uint8_t)(i + 1U);
        share->data[6] = (uint8_t)secret.len;
        share->data[7] = 0U;
        memcpy(share->data + 8U, set_id, sizeof(set_id));
        for (j = 0U; j < secret.len; ++j) {
            uint8_t a1 = coefficients[j];
            uint8_t a2 = coefficients[secret.len + j];
            uint8_t x = (uint8_t)(i + 1U);
            uint8_t y = secret.data[j] ^
                recovery_gf_multiply(a1, x) ^
                recovery_gf_multiply(a2, recovery_gf_multiply(x, x));
            share->data[CIS_RECOVERY_HEADER_SIZE + j] = y;
        }
        share->len = CIS_RECOVERY_HEADER_SIZE + secret.len;
    }
    recovery_error(error, CIS_OK, "ok");
cleanup:
    recovery_wipe(coefficients, sizeof(coefficients));
    recovery_wipe(set_id, sizeof(set_id));
    if (status != CIS_OK) {
        for (i = 0U; i < CIS_KEY_RECOVERY_SHARE_COUNT; ++i) {
            recovery_wipe(shares[i].data, sizeof(shares[i].data));
            shares[i].len = 0U;
        }
    }
    return status;
}

/* 验证三份恢复材料属于同一份额集合且索引互异，再执行拉格朗日插值。 */
cis_status_t cis_key_recovery_reconstruct(
    const cis_key_recovery_share_t shares[CIS_KEY_RECOVERY_THRESHOLD],
    cis_mut_bytes_t *secret, cis_error_t *error)
{
    size_t secret_length;
    size_t byte_index;
    size_t i;
    size_t j;
    if (shares == NULL || secret == NULL || secret->data == NULL) {
        recovery_error(error, CIS_ERR_INVALID_ARGUMENT, "key.recovery.reconstruct.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    secret->len = 0U;
    recovery_wipe(secret->data, secret->capacity);
    if (shares[0].len < CIS_RECOVERY_HEADER_SIZE + 16U ||
        memcmp(shares[0].data, "CISR", 4U) != 0 ||
        shares[0].data[4] != CIS_RECOVERY_VERSION ||
        (shares[0].data[6] != 16U && shares[0].data[6] != 32U)) {
        recovery_error(error, CIS_ERR_INTEGRITY, "key.recovery.share_format_invalid");
        return CIS_ERR_INTEGRITY;
    }
    secret_length = shares[0].data[6];
    if (secret->capacity < secret_length) {
        recovery_error(error, CIS_ERR_BUFFER_TOO_SMALL, "key.recovery.output_too_small");
        return CIS_ERR_BUFFER_TOO_SMALL;
    }
    for (i = 0U; i < CIS_KEY_RECOVERY_THRESHOLD; ++i) {
        if (shares[i].len != CIS_RECOVERY_HEADER_SIZE + secret_length ||
            memcmp(shares[i].data, "CISR", 4U) != 0 ||
            shares[i].data[4] != CIS_RECOVERY_VERSION ||
            shares[i].data[6] != secret_length ||
            memcmp(shares[0].data + 8U, shares[i].data + 8U, 16U) != 0 ||
            shares[i].data[5] == 0U || shares[i].data[5] > CIS_KEY_RECOVERY_SHARE_COUNT) {
            recovery_error(error, CIS_ERR_INTEGRITY, "key.recovery.share_mismatch");
            return CIS_ERR_INTEGRITY;
        }
        for (j = 0U; j < i; ++j) {
            if (shares[i].data[5] == shares[j].data[5]) {
                recovery_error(error, CIS_ERR_INTEGRITY, "key.recovery.share_duplicate");
                return CIS_ERR_INTEGRITY;
            }
        }
    }
    for (byte_index = 0U; byte_index < secret_length; ++byte_index) {
        uint8_t value = 0U;
        for (i = 0U; i < CIS_KEY_RECOVERY_THRESHOLD; ++i) {
            uint8_t xi = shares[i].data[5];
            uint8_t yi = shares[i].data[CIS_RECOVERY_HEADER_SIZE + byte_index];
            uint8_t basis = 1U;
            for (j = 0U; j < CIS_KEY_RECOVERY_THRESHOLD; ++j) {
                if (i != j) {
                    uint8_t xj = shares[j].data[5];
                    basis = recovery_gf_multiply(
                        basis, recovery_gf_multiply(xj, recovery_gf_inverse((uint8_t)(xi ^ xj))));
                }
            }
            value ^= recovery_gf_multiply(yi, basis);
        }
        secret->data[byte_index] = value;
    }
    secret->len = secret_length;
    recovery_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 安全清理一份恢复材料，防止离线份额在恢复进程内存中继续残留。 */
void cis_key_recovery_share_clear(cis_key_recovery_share_t *share)
{
    if (share == NULL) return;
    recovery_wipe(share->data, sizeof(share->data));
    share->len = 0U;
}
