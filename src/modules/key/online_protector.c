/* 中文模块说明：在线保护材料来源的统一校验与生命周期分发。 */
#include "certservers/modules/key/ports/online_protector.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入清除错误路径中的保护密钥缓冲区。 */
static void online_protector_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置稳定错误键，不包含秘密来源的内部细节。 */
static void online_protector_set_error(cis_error_t *error, cis_status_t code,
                                       const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = code;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 从受控来源解锁在线保护密钥；禁止接受空缓冲区或不符合密钥长度的结果。 */
cis_status_t cis_online_protector_unlock(cis_online_protector_t *protector,
                                         cis_mut_bytes_t *out_key,
                                         cis_error_t *error)
{
    cis_status_t status;
    if (protector == NULL || protector->unlock == NULL || out_key == NULL ||
        out_key->data == NULL || out_key->capacity < 16U) {
        online_protector_set_error(error, CIS_ERR_INVALID_ARGUMENT,
                                   "key.online_protector.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    out_key->len = 0U;
    status = protector->unlock(protector->context, out_key, error);
    if (status != CIS_OK) {
        online_protector_wipe(out_key->data, out_key->capacity);
        out_key->len = 0U;
        return status;
    }
    if (out_key->len != 16U && out_key->len != 32U) {
        online_protector_wipe(out_key->data, out_key->capacity);
        out_key->len = 0U;
        online_protector_set_error(error, CIS_ERR_INTEGRITY,
                                   "key.online_protector.invalid_key_length");
        return CIS_ERR_INTEGRITY;
    }
    online_protector_set_error(error, CIS_OK, "ok");
    return CIS_OK;
}

/* 释放在线保护来源；无回调时安全忽略。 */
void cis_online_protector_lock(cis_online_protector_t *protector)
{
    if (protector != NULL && protector->lock != NULL)
        protector->lock(protector->context);
}
