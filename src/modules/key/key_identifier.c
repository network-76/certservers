/* 中文模块说明：KEY-ID 使用随机 UUIDv4 编码，与业务对象 ID 和硬件索引分离。 */
#include "certservers/modules/key/ports/key_identifier.h"
#include <stdio.h>
#include <string.h>

/* 生成 122 位随机 UUIDv4 KEY-ID；版本/变体位按 RFC 4122 格式固定。 */
cis_status_t cis_key_id_generate(cis_crypto_engine_t *engine,
                                 cis_key_id_text_t *out_id,
                                 cis_error_t *error)
{
    uint8_t random[16];
    cis_mut_bytes_t output = {random, sizeof(random), 0U};
    int written;
    cis_status_t status;
    if (engine == NULL || out_id == NULL) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INVALID_ARGUMENT;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "key.id.arguments_invalid");
        }
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(random, 0, sizeof(random));
    memset(out_id, 0, sizeof(*out_id));
    status = cis_crypto_engine_random_bytes(engine, &output, error);
    if (status != CIS_OK || output.len != sizeof(random)) {
        memset(random, 0, sizeof(random));
        if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        return status;
    }
    random[6] = (uint8_t)((random[6] & 0x0fU) | 0x40U);
    random[8] = (uint8_t)((random[8] & 0x3fU) | 0x80U);
    written = snprintf(out_id->value, sizeof(out_id->value),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        random[0], random[1], random[2], random[3], random[4], random[5],
        random[6], random[7], random[8], random[9], random[10], random[11],
        random[12], random[13], random[14], random[15]);
    memset(random, 0, sizeof(random));
    if (written != 36) {
        memset(out_id, 0, sizeof(*out_id));
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INTERNAL;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "key.id.format_failed");
        }
        return CIS_ERR_INTERNAL;
    }
    return CIS_OK;
}
