/* 中文测试说明：验证软件备份创建、完整性验证、恢复和单副本销毁流程。 */
#include "certservers/modules/key/ports/key_backup.h"
#include "certservers/modules/key/application/key_backup_service.h"
#include <stdio.h>
#include <string.h>

static uint8_t object_data[4096];
static size_t object_length;
static uint8_t wrapped_data[1024], nonce_data[12], tag_data[16], digest_data[32];
static char backup_state[24] = "NONE";
static cis_key_backup_record_t stored_record;
static cis_key_id_text_t generated_backup_id;
static char stored_backup_id[37];
static char stored_key_id[37];

/* 模拟密码学随机数；仅供测试，不得用于生产。 */
static cis_status_t fake_random(void *ctx, cis_mut_bytes_t *out, cis_error_t *error)
{
    static uint8_t next = 1U;
    size_t i;
    (void)ctx; (void)error;
    for (i = 0U; i < out->capacity; ++i) out->data[i] = next++;
    out->len = out->capacity;
    return CIS_OK;
}

/* 模拟 SM4-GCM 加密，测试只验证工作流数据传递。 */
static cis_status_t fake_encrypt(void *ctx, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t plain, cis_mut_bytes_t *cipher,
    cis_mut_bytes_t *tag, cis_error_t *error)
{
    (void)ctx; (void)key; (void)nonce; (void)aad; (void)error;
    memcpy(cipher->data, plain.data, plain.len); cipher->len = plain.len;
    memset(tag->data, 0x6a, 16U); tag->len = 16U;
    return CIS_OK;
}

/* 模拟 SM4-GCM 解密，测试只验证工作流数据传递。 */
static cis_status_t fake_decrypt(void *ctx, cis_bytes_view_t key, cis_bytes_view_t nonce,
    cis_bytes_view_t aad, cis_bytes_view_t cipher, cis_bytes_view_t tag,
    cis_mut_bytes_t *plain, cis_error_t *error)
{
    (void)ctx; (void)key; (void)nonce; (void)aad; (void)tag; (void)error;
    memcpy(plain->data, cipher.data, cipher.len); plain->len = cipher.len;
    return CIS_OK;
}

/* 模拟 SM2 公钥封装 DEK。 */
static cis_status_t fake_wrap(void *ctx, cis_bytes_view_t key, cis_bytes_view_t plain,
                              cis_mut_bytes_t *wrapped, cis_error_t *error)
{
    (void)ctx; (void)key; (void)error;
    memcpy(wrapped->data, plain.data, plain.len); wrapped->len = plain.len;
    return CIS_OK;
}

/* 模拟 SM2 私钥解封 DEK。 */
static cis_status_t fake_unwrap(void *ctx, cis_bytes_view_t key, cis_bytes_view_t wrapped,
                                cis_mut_bytes_t *plain, cis_error_t *error)
{
    (void)ctx; (void)key; (void)error;
    memcpy(plain->data, wrapped.data, wrapped.len); plain->len = wrapped.len;
    return CIS_OK;
}

/* 模拟 SM3 摘要；同一输入必须产生同一测试摘要。 */
static cis_status_t fake_digest(void *ctx, cis_bytes_view_t input,
                                cis_mut_bytes_t *digest, cis_error_t *error)
{
    size_t i;
    (void)ctx; (void)error;
    memset(digest->data, 0, 32U);
    for (i = 0U; i < input.len; ++i) digest->data[i % 32U] ^= input.data[i];
    digest->len = 32U;
    return CIS_OK;
}

/* 将备份密文写入测试存储。 */
static cis_status_t storage_write(void *ctx, cis_str_view_t locator,
                                  cis_bytes_view_t data, cis_error_t *error)
{
    (void)ctx; (void)locator; (void)error;
    if (data.len > sizeof(object_data)) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(object_data, data.data, data.len); object_length = data.len;
    return CIS_OK;
}

/* 从测试存储读取备份密文。 */
static cis_status_t storage_read(void *ctx, cis_str_view_t locator,
                                 cis_mut_bytes_t *out, cis_error_t *error)
{
    (void)ctx; (void)locator; (void)error;
    if (out->capacity < object_length) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(out->data, object_data, object_length); out->len = object_length;
    return CIS_OK;
}

/* 幂等删除测试存储对象。 */
static cis_status_t storage_remove(void *ctx, cis_str_view_t locator, cis_error_t *error)
{
    (void)ctx; (void)locator; (void)error;
    memset(object_data, 0, sizeof(object_data)); object_length = 0U;
    return CIS_OK;
}

/* 模拟备份 Repository，复制全部短期元数据以便后续恢复。 */
static cis_status_t repository_insert(cis_db_txn_t *txn,
                                      const cis_key_backup_record_t *record,
                                      cis_error_t *error)
{
    (void)txn; (void)error;
    memcpy(wrapped_data, record->wrapped_data_key.data, record->wrapped_data_key.len);
    memcpy(nonce_data, record->content_nonce.data, record->content_nonce.len);
    memcpy(tag_data, record->content_tag.data, record->content_tag.len);
    memcpy(digest_data, record->integrity_digest.data, record->integrity_digest.len);
    memcpy(stored_backup_id, record->backup_id.data, record->backup_id.len);
    stored_backup_id[record->backup_id.len] = '\0';
    stored_record.backup_id = (cis_str_view_t){stored_backup_id, record->backup_id.len};
    memcpy(stored_key_id, record->key_id.data, record->key_id.len);
    stored_key_id[record->key_id.len] = '\0';
    stored_record.key_id = (cis_str_view_t){stored_key_id, record->key_id.len};
    stored_record.storage_locator = (cis_str_view_t){stored_backup_id, record->backup_id.len};
    stored_record.wrapped_data_key = (cis_str_view_t){(const char *)wrapped_data, record->wrapped_data_key.len};
    stored_record.content_nonce = (cis_str_view_t){(const char *)nonce_data, sizeof(nonce_data)};
    stored_record.content_tag = (cis_str_view_t){(const char *)tag_data, sizeof(tag_data)};
    stored_record.integrity_digest = (cis_str_view_t){(const char *)digest_data, sizeof(digest_data)};
    memset(backup_state, 0, sizeof(backup_state));
    memcpy(backup_state, record->lifecycle_state.data, record->lifecycle_state.len);
    stored_record.lifecycle_state = (cis_str_view_t){backup_state, record->lifecycle_state.len};
    return CIS_OK;
}

/* 模拟状态比较更新，拒绝错误的前置状态。 */
static cis_status_t repository_update(cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_str_view_t expected, cis_str_view_t next, cis_error_t *error)
{
    (void)txn; (void)backup_id; (void)error;
    if (strlen(backup_state) != expected.len ||
        memcmp(backup_state, expected.data, expected.len) != 0) return CIS_ERR_CONFLICT;
    memset(backup_state, 0, sizeof(backup_state));
    memcpy(backup_state, next.data, next.len);
    stored_record.lifecycle_state = (cis_str_view_t){backup_state, next.len};
    return CIS_OK;
}


/* 模拟备份元数据查询，验证按备份 ID 恢复路径。 */
static cis_status_t repository_find(cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_key_backup_record_buffer_t *out, cis_error_t *error)
{
    (void)txn; (void)error;
    if (backup_id.len != stored_record.backup_id.len ||
        memcmp(backup_id.data, stored_record.backup_id.data, backup_id.len) != 0)
        return CIS_ERR_NOT_FOUND;
    out->record = stored_record;
    return CIS_OK;
}

/* 验证创建、恢复和销毁三个步骤均按状态机执行。 */
int main(void)
{
    cis_crypto_engine_t engine;
    cis_key_backup_storage_t storage = {NULL, storage_write, storage_read, storage_remove};
    uint8_t private_key[] = "test private key";
    uint8_t public_key[] = {0x01U};
    uint8_t restored[64] = {0};
    cis_key_backup_prepared_t prepared;
    cis_key_backup_record_buffer_t loaded_record;
    cis_mut_bytes_t output = {restored, sizeof(restored), 0U};
    cis_error_t error;
    memset(&engine, 0, sizeof(engine));
    engine.random_bytes = fake_random;
    engine.sm4_gcm_encrypt = fake_encrypt;
    engine.sm4_gcm_decrypt = fake_decrypt;
    engine.sm2_wrap = fake_wrap;
    engine.sm2_unwrap = fake_unwrap;
    engine.sm3_digest = fake_digest;
    if (cis_key_backup_prepare(&engine,
        (cis_str_view_t){"00000000-0000-4000-8000-000000000001", 36U},
        (cis_bytes_view_t){public_key, sizeof(public_key)},
        (cis_bytes_view_t){private_key, sizeof(private_key) - 1U},
        &prepared, &error) != CIS_OK) return 1;
    generated_backup_id = prepared.backup_id;
    if (cis_key_backup_insert_prepared((cis_db_txn_t *)1, repository_insert,
        &prepared, &error) != CIS_OK) return 2;
    if (cis_key_backup_store_prepared(&storage, &prepared, &error) != CIS_OK) return 3;
    if (cis_key_backup_verify_storage(&engine, &storage, &prepared.record,
        &error) != CIS_OK) return 4;
    if (cis_key_backup_activate((cis_db_txn_t *)1, repository_update,
        (cis_str_view_t){generated_backup_id.value, 36U}, &error) != CIS_OK) return 5;
    cis_key_backup_prepared_clear(&prepared);
    memset(&loaded_record, 0, sizeof(loaded_record));
    if (repository_find((cis_db_txn_t *)1,
        (cis_str_view_t){generated_backup_id.value, 36U},
        &loaded_record, &error) != CIS_OK) return 6;
    if (cis_key_backup_restore(&engine, &storage, &loaded_record.record,
        (cis_bytes_view_t){private_key, sizeof(private_key)},
        &output, &error) != CIS_OK) return 7;
    memset(&loaded_record, 0, sizeof(loaded_record));
    if (output.len != sizeof(private_key) - 1U ||
        memcmp(output.data, private_key, output.len) != 0) return 8;
    if (cis_key_backup_begin_destroy((cis_db_txn_t *)1, repository_update,
        stored_record.backup_id, &error) != CIS_OK) return 9;
    if (cis_key_backup_remove_storage(&storage, stored_record.storage_locator,
        &error) != CIS_OK) return 10;
    if (cis_key_backup_finish_destroy((cis_db_txn_t *)1, repository_update,
        stored_record.backup_id, &error) != CIS_OK) return 11;
    if (object_length != 0U || strcmp(backup_state, "DESTROYED") != 0) return 12;
    if (cis_key_backup_service_create_software(NULL, NULL, NULL,
        (cis_bytes_view_t){NULL, 0U}, (cis_str_view_t){NULL, 0U},
        (cis_bytes_view_t){NULL, 0U}, NULL, NULL, NULL,
        &generated_backup_id, &error) != CIS_ERR_INVALID_ARGUMENT) return 13;
    if (cis_key_backup_service_restore_software(NULL, NULL, NULL, NULL,
        (cis_str_view_t){NULL, 0U}, (cis_bytes_view_t){NULL, 0U},
        NULL, &error) != CIS_ERR_INVALID_ARGUMENT) return 14;
    if (cis_key_backup_service_destroy_copy(NULL, NULL, NULL, NULL,
        (cis_str_view_t){NULL, 0U}, &error) != CIS_ERR_INVALID_ARGUMENT) return 15;
    if (cis_key_backup_service_destroy_all_for_key(NULL, NULL, NULL, NULL,
        NULL, NULL, (cis_str_view_t){NULL, 0U}, &error) != CIS_ERR_INVALID_ARGUMENT) return 16;
    if (cis_key_backup_service_destroy_key_software(NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL,
        (cis_str_view_t){NULL, 0U}, &error) != CIS_ERR_INVALID_ARGUMENT) return 17;
    (void)printf("key backup lifecycle ready\n");
    return 0;
}
