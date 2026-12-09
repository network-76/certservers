/* 中文测试说明：验证服务端 KEY-ID 生成、软件私钥受控解封、签名和公开验签。 */
#include "certservers/modules/key/application/key_service.h"
#include <stdio.h>
#include <string.h>

static unsigned int lock_count;
static unsigned int insert_count;
static unsigned int destroy_count;
static const uint8_t private_value[] = {0x31U, 0x32U};
static const uint8_t public_value[] = {0x41U};
static const uint8_t encrypted_value[] = {0x51U, 0x52U};
static const uint8_t nonce_value[12] = {0};
static const uint8_t tag_value[16] = {0};
static const uint8_t message_value[] = {0x61U, 0x62U};

/* 模拟密码学随机数；仅供单元测试，不得用于生产。 */
static cis_status_t fake_random(void *ctx, cis_mut_bytes_t *out, cis_error_t *error)
{
    (void)ctx; (void)error;
    memset(out->data, 0x17, out->capacity);
    out->len = out->capacity;
    return CIS_OK;
}

/* 模拟 SM2 密钥生成，返回固定测试材料。 */
static cis_status_t fake_generate(void *ctx, const cis_crypto_key_spec_t *spec,
                                  cis_crypto_key_material_t *out, cis_error_t *error)
{
    (void)ctx; (void)spec; (void)error;
    memcpy(out->private_der.data, private_value, sizeof(private_value));
    out->private_der.len = sizeof(private_value);
    memcpy(out->public_der.data, public_value, sizeof(public_value));
    out->public_der.len = sizeof(public_value);
    return CIS_OK;
}

/* 模拟 SM4-GCM 加密，测试只验证输入输出缓冲区和调用顺序。 */
static cis_status_t fake_encrypt(void *ctx, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t plain, cis_mut_bytes_t *cipher,
    cis_mut_bytes_t *tag, cis_error_t *error)
{
    (void)ctx; (void)key; (void)nonce; (void)aad; (void)error;
    memcpy(cipher->data, plain.data, plain.len);
    cipher->len = plain.len;
    memset(tag->data, 0x28, 16U);
    tag->len = 16U;
    return CIS_OK;
}

/* 模拟 SM4-GCM 解密；真实认证标签验证由目标密码提供者测试覆盖。 */
static cis_status_t fake_decrypt(void *ctx, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t cipher, cis_bytes_view_t tag,
    cis_mut_bytes_t *plain, cis_error_t *error)
{
    (void)ctx; (void)key; (void)nonce; (void)aad; (void)tag; (void)error;
    if (plain->capacity < cipher.len) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(plain->data, cipher.data, cipher.len);
    plain->len = cipher.len;
    return CIS_OK;
}

/* 模拟 SM2 签名并返回固定签名。 */
static cis_status_t fake_sign(void *ctx, cis_bytes_view_t private_der,
    cis_bytes_view_t message, cis_mut_bytes_t *signature, cis_error_t *error)
{
    (void)ctx; (void)private_der; (void)message; (void)error;
    if (signature->capacity < 1U) return CIS_ERR_BUFFER_TOO_SMALL;
    signature->data[0] = 0x7aU;
    signature->len = 1U;
    return CIS_OK;
}

/* 模拟 SM2 验签，检查测试签名值。 */
static cis_status_t fake_verify(void *ctx, cis_bytes_view_t public_der,
    cis_bytes_view_t message, cis_bytes_view_t signature, cis_error_t *error)
{
    (void)ctx; (void)public_der; (void)message; (void)error;
    return signature.len == 1U && signature.data[0] == 0x7aU
        ? CIS_OK : CIS_ERR_INTEGRITY;
}

/* 模拟在线保护材料来源解锁。 */
static cis_status_t fake_unlock(void *ctx, cis_mut_bytes_t *out, cis_error_t *error)
{
    (void)ctx; (void)error;
    memset(out->data, 0x39, 16U);
    out->len = 16U;
    return CIS_OK;
}

/* 记录在线保护来源的锁定调用。 */
static void fake_lock(void *ctx) { (void)ctx; lock_count++; }

/* 模拟密钥元数据插入，确认创建时写入的是密文而非明文。 */
static cis_status_t fake_insert(cis_db_txn_t *txn, const cis_key_record_t *record,
                                cis_error_t *error)
{
    (void)txn; (void)error;
    if (record->encrypted_private_material.data == NULL ||
        record->encrypted_private_material.len != sizeof(private_value) ||
        record->public_material.len != sizeof(public_value)) return CIS_ERR_INTEGRITY;
    insert_count++;
    return CIS_OK;
}

/* 模拟 Repository 查询，返回活动软件 SM2 签名密钥的受保护元数据。 */
static cis_status_t fake_find(cis_db_txn_t *txn, cis_str_view_t key_id,
                              cis_key_record_buffer_t *out, cis_error_t *error)
{
    (void)txn; (void)error;
    memcpy(out->key_id, key_id.data, key_id.len);
    out->key_id[key_id.len] = '\0';
    memcpy(out->algorithm, "SM2", 4U);
    memcpy(out->key_usage, "SIGN", 5U);
    memcpy(out->protection_mode, "SOFTWARE", 9U);
    memcpy(out->storage_kind, "SOFTWARE", 9U);
    memcpy(out->lifecycle_state, "ACTIVE", 7U);
    memcpy(out->protection_key_id, "online-primary", 15U);
    memcpy(out->public_material, public_value, sizeof(public_value));
    memcpy(out->encrypted_private_material, encrypted_value, sizeof(encrypted_value));
    memcpy(out->private_material_nonce, nonce_value, sizeof(nonce_value));
    memcpy(out->private_material_tag, tag_value, sizeof(tag_value));
    out->record.key_id = (cis_str_view_t){out->key_id, key_id.len};
    out->record.algorithm = (cis_str_view_t){out->algorithm, 3U};
    out->record.key_usage = (cis_str_view_t){out->key_usage, 4U};
    out->record.protection_mode = (cis_str_view_t){out->protection_mode, 8U};
    out->record.storage_kind = (cis_str_view_t){out->storage_kind, 8U};
    out->record.lifecycle_state = (cis_str_view_t){out->lifecycle_state, 6U};
    out->record.protection_key_id = (cis_str_view_t){out->protection_key_id, 14U};
    out->record.public_material = (cis_str_view_t){(const char *)out->public_material, sizeof(public_value)};
    out->record.encrypted_private_material = (cis_str_view_t){
        (const char *)out->encrypted_private_material, sizeof(encrypted_value)};
    out->record.private_material_nonce = (cis_str_view_t){
        (const char *)out->private_material_nonce, sizeof(nonce_value)};
    out->record.private_material_tag = (cis_str_view_t){
        (const char *)out->private_material_tag, sizeof(tag_value)};
    return CIS_OK;
}


/* 模拟证书、任务、备份和恢复路径均已完成处置的销毁前置检查。 */
static cis_status_t fake_destroy_guard(cis_db_txn_t *txn, cis_str_view_t key_id,
                                       cis_error_t *error)
{
    (void)txn; (void)key_id; (void)error;
    return CIS_OK;
}

/* 模拟 Repository 清除软件密钥密文并写入终态。 */
static cis_status_t fake_destroy_material(cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_error_t *error)
{
    (void)txn; (void)key_id; (void)error;
    if (expected_state.len != 6U || memcmp(expected_state.data, "ACTIVE", 6U) != 0)
        return CIS_ERR_INVALID_STATE;
    destroy_count++;
    return CIS_OK;
}

/* 验证自动 KEY-ID、签名、验签、销毁前置检查和清理流程。 */
int main(void)
{
    cis_crypto_engine_t crypto;
    cis_online_protector_t protector;
    cis_key_service_t service;
    cis_key_prepared_t prepared;
    cis_key_id_text_t key_id;
    cis_key_record_buffer_t record;
    uint8_t signature_data[16] = {0};
    cis_mut_bytes_t signature = {signature_data, sizeof(signature_data), 0U};
    cis_error_t error;
    memset(&crypto, 0, sizeof(crypto));
    crypto.random_bytes = fake_random;
    crypto.generate_sm2 = fake_generate;
    crypto.sm4_gcm_encrypt = fake_encrypt;
    crypto.sm4_gcm_decrypt = fake_decrypt;
    crypto.sign_sm2 = fake_sign;
    crypto.verify_sm2 = fake_verify;
    protector.context = NULL;
    protector.unlock = fake_unlock;
    protector.lock = fake_lock;
    service.crypto = &crypto;
    service.online_protector = &protector;
    service.online_protection_key_id = (cis_str_view_t){"online-primary", 14U};
    if (cis_key_service_prepare_software_sm2(
        &service, CIS_CRYPTO_KEY_USAGE_SIGN,
        (cis_str_view_t){"CERTIFICATE_REQUEST", 19U},
        (cis_str_view_t){"request-auto", 12U},
        &prepared, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 1 (lock_count=%u)\\n", lock_count); return 1; }
    key_id = prepared.key_id;
    if (key_id.value[14] != '4' || key_id.value[19] != '8') { (void)printf("key operation smoke failed at step 2 (lock_count=%u)\\n", lock_count); return 2; }
    if (cis_key_service_persist_prepared(
        (cis_db_txn_t *)1, fake_insert, &prepared, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 3 (lock_count=%u)\\n", lock_count); return 3; }
    cis_key_service_prepared_clear(&prepared);
    if (insert_count != 1U) { (void)printf("key operation smoke failed at step 4 (lock_count=%u)\\n", lock_count); return 4; }
    memset(&record, 0, sizeof(record));
    if (cis_key_service_load_record((cis_db_txn_t *)1,
        (cis_str_view_t){key_id.value, 36U}, fake_find, &record, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 5 (lock_count=%u)\\n", lock_count); return 5; }
    if (cis_key_service_sign_loaded(&service,
        (cis_str_view_t){key_id.value, 36U}, &record,
        (cis_bytes_view_t){message_value, sizeof(message_value)},
        &signature, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 6 (lock_count=%u)\\n", lock_count); return 6; }
    if (signature.len != 1U || signature.data[0] != 0x7aU) { (void)printf("key operation smoke failed at step 7 (lock_count=%u)\\n", lock_count); return 7; }
    memset(&record, 0, sizeof(record));
    if (cis_key_service_load_record((cis_db_txn_t *)1,
        (cis_str_view_t){key_id.value, 36U}, fake_find, &record, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 8 (lock_count=%u)\\n", lock_count); return 8; }
    if (cis_key_service_verify_loaded(&service,
        (cis_str_view_t){key_id.value, 36U}, &record,
        (cis_bytes_view_t){message_value, sizeof(message_value)},
        (cis_bytes_view_t){signature.data, signature.len}, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 9 (lock_count=%u)\\n", lock_count); return 9; }
    if (lock_count != 2U) { (void)printf("key operation smoke failed at step 10 (lock_count=%u)\\n", lock_count); return 10; }
    if (cis_key_service_destroy_software((cis_db_txn_t *)1,
        (cis_str_view_t){key_id.value, 36U}, fake_find,
        fake_destroy_guard, fake_destroy_material, &error) != CIS_OK) { (void)printf("key operation smoke failed at step 11 (lock_count=%u)\\n", lock_count); return 11; }
    if (destroy_count != 1U) { (void)printf("key operation smoke failed at step 12 (lock_count=%u)\\n", lock_count); return 12; }
    (void)printf("key operation workflow ready\n");
    return 0;
}
