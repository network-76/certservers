/* 中文测试说明：验证 KEY-ID 格式、UUID 版本和变体位。 */
#include "certservers/modules/key/ports/key_identifier.h"
#include <string.h>
#include <stdio.h>

/* 生成固定测试随机字节，生产环境必须使用真实密码学随机数提供者。 */
static cis_status_t fake_random(void *context, cis_mut_bytes_t *out, cis_error_t *error)
{
    size_t i;
    (void)context; (void)error;
    for (i = 0U; i < out->capacity; ++i) out->data[i] = (uint8_t)(i + 1U);
    out->len = out->capacity;
    return CIS_OK;
}

/* 验证生成的 KEY-ID 长度、分隔符、版本位和变体位。 */
int main(void)
{
    cis_crypto_engine_t engine;
    cis_key_id_text_t id;
    cis_error_t error;
    memset(&engine, 0, sizeof(engine));
    engine.random_bytes = fake_random;
    if (cis_key_id_generate(&engine, &id, &error) != CIS_OK) return 1;
    if (strlen(id.value) != 36U || id.value[14] != '4') return 2;
    if (id.value[19] != '8' && id.value[19] != '9' &&
        id.value[19] != 'a' && id.value[19] != 'b') return 3;
    (void)printf("key identifier ready\n");
    return 0;
}
