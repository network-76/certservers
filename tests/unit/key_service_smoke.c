/* 中文测试说明：验证软件密钥生成用例的在线解锁、加密入库和资源清理顺序。 */
#include "certservers/modules/key/application/key_service.h"
#include <string.h>
#include <stdio.h>

static int locked = 0;
static int inserted = 0;

/* 模拟密码提供者生成测试密钥材料；仅使用非秘密占位数据。 */
static cis_status_t fake_generate(void *ctx, const cis_crypto_key_spec_t *spec,
                                  cis_crypto_key_material_t *out, cis_error_t *error)
{
    (void)ctx; (void)spec; (void)error;
    out->private_der.data[0] = 0x11U; out->private_der.len = 1U;
    out->public_der.data[0] = 0x22U; out->public_der.len = 1U;
    return CIS_OK;
}

/* 模拟随机数生成；测试中使用固定 nonce，不用于生产密码学。 */
static cis_status_t fake_random(void *ctx, cis_mut_bytes_t *out, cis_error_t *error)
{
    (void)ctx; (void)error;
    memset(out->data, 0x33, out->capacity); out->len = out->capacity;
    return CIS_OK;
}

/* 模拟认证加密，将测试字节复制到密文缓冲区。 */
static cis_status_t fake_encrypt(void *ctx, cis_bytes_view_t key, cis_bytes_view_t nonce,
                                 cis_bytes_view_t aad, cis_bytes_view_t plain,
                                 cis_mut_bytes_t *cipher, cis_mut_bytes_t *tag,
                                 cis_error_t *error)
{
    (void)ctx; (void)key; (void)nonce; (void)aad; (void)error;
    memcpy(cipher->data, plain.data, plain.len); cipher->len = plain.len;
    memset(tag->data, 0x44, 16U); tag->len = 16U;
    return CIS_OK;
}

/* 模拟在线保护来源解锁；生产实现必须连接受控秘密来源。 */
static cis_status_t fake_unlock(void *ctx, cis_mut_bytes_t *out, cis_error_t *error)
{
    (void)ctx; (void)error;
    memset(out->data, 0x55, 16U); out->len = 16U;
    return CIS_OK;
}

/* 模拟在线保护来源锁定并记录关闭调用。 */
static void fake_lock(void *ctx) { (void)ctx; locked++; }

/* 检查 Repository 收到的是密文、公开密钥和元数据，不是明文私钥。 */
static cis_status_t fake_insert(cis_db_txn_t *txn, const cis_key_record_t *record,
                                cis_error_t *error)
{
    (void)txn; (void)error;
    if (record->encrypted_private_material.len != 1U ||
        record->private_material_nonce.len != 12U ||
        record->private_material_tag.len != 16U ||
        record->protection_key_id.len == 0U ||
        record->storage_kind.len != 8U) return CIS_ERR_INTEGRITY;
    inserted++;
    return CIS_OK;
}

/* 验证密钥生成成功、密文元数据入库且在线保护来源最终锁定。 */
int main(void)
{
    cis_crypto_engine_t crypto;
    cis_online_protector_t protector;
    cis_key_service_t service;
    cis_key_prepared_t prepared;
    cis_key_id_text_t out_key_id;
    cis_error_t error;
    memset(&crypto, 0, sizeof(crypto));
    crypto.generate_sm2 = fake_generate;
    crypto.random_bytes = fake_random;
    crypto.sm4_gcm_encrypt = fake_encrypt;
    protector.context = NULL;
    protector.unlock = fake_unlock;
    protector.lock = fake_lock;
    service.crypto = &crypto;
    service.online_protector = &protector;
    service.online_protection_key_id = (cis_str_view_t){"online-primary", 14U};
    if (cis_key_service_prepare_software_sm2(
        &service, CIS_CRYPTO_KEY_USAGE_SIGN,
        (cis_str_view_t){"CERTIFICATE_REQUEST", 19U},
        (cis_str_view_t){"request-1", 9U},
        &prepared, &error) != CIS_OK) return 1;
    if (cis_key_service_persist_prepared(
        (cis_db_txn_t *)1, fake_insert, &prepared, &error) != CIS_OK) return 2;
    cis_key_service_prepared_clear(&prepared);
    if (inserted != 1 || locked != 1) return 3;
    if (cis_key_service_create_software_sm2(NULL, &service,
        CIS_CRYPTO_KEY_USAGE_SIGN,
        (cis_str_view_t){"CERTIFICATE_REQUEST", 19U},
        (cis_str_view_t){"request-1", 9U},
        fake_insert, &out_key_id, &error) != CIS_ERR_INVALID_ARGUMENT) return 4;
    (void)printf("key service workflow ready\n");
    return 0;
}
