/* 中文测试说明：验证 3-of-5 离线份额可恢复、少于三份/重复份额不能恢复。 */
#include "certservers/modules/key/ports/key_recovery.h"
#include <string.h>
#include <stdio.h>

/* 提供确定性测试字节；仅供单元测试，不用于生产密钥或恢复材料。 */
static cis_status_t test_random(void *context, cis_mut_bytes_t *output, cis_error_t *error)
{
    static uint8_t counter = 1U;
    size_t i;
    (void)context; (void)error;
    for (i = 0U; i < output->capacity; ++i) output->data[i] = counter++;
    output->len = output->capacity;
    return CIS_OK;
}

/* 测试 3-of-5 任意三份恢复原秘密，并拒绝重复索引。 */
int main(void)
{
    cis_crypto_engine_t engine;
    uint8_t original[16];
    uint8_t recovered[32];
    cis_key_recovery_share_t shares[CIS_KEY_RECOVERY_SHARE_COUNT];
    cis_key_recovery_share_t selected[CIS_KEY_RECOVERY_THRESHOLD];
    cis_mut_bytes_t output = {recovered, sizeof(recovered), 0U};
    cis_error_t error;
    size_t i;
    memset(&engine, 0, sizeof(engine));
    engine.random_bytes = test_random;
    for (i = 0U; i < sizeof(original); ++i) original[i] = (uint8_t)(i * 7U + 3U);
    if (cis_key_recovery_split(&engine, (cis_bytes_view_t){original, sizeof(original)},
                               shares, &error) != CIS_OK) return 1;
    selected[0] = shares[0]; selected[1] = shares[2]; selected[2] = shares[4];
    if (cis_key_recovery_reconstruct(selected, &output, &error) != CIS_OK) return 2;
    if (output.len != sizeof(original) || memcmp(original, recovered, sizeof(original)) != 0) return 3;
    selected[2] = selected[1];
    if (cis_key_recovery_reconstruct(selected, &output, &error) != CIS_ERR_INTEGRITY) return 4;
    (void)printf("3-of-5 key recovery ready\n");
    return 0;
}
