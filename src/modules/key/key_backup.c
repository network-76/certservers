/* 中文模块说明：实现软件密钥备份、完整性校验、恢复和单副本销毁编排。 */
#include "certservers/modules/key/ports/key_backup.h"
#include <stdio.h>
#include <string.h>

#define CIS_KEY_BACKUP_CIPHERTEXT_MAX 4096U
#define CIS_KEY_BACKUP_WRAPPED_KEY_MAX 1024U
#define CIS_KEY_BACKUP_DIGEST_INPUT_MAX 8192U

/* 使用 volatile 写入清理 DEK、私钥和临时密文缓冲区。 */
static void key_backup_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不包含密钥内容的稳定错误键。 */
static void key_backup_error(cis_error_t *error, cis_status_t status,
                             const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验备份元数据文本字段，拒绝空值、超长值和内嵌 NUL。 */
static int key_backup_text_valid(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 构造绑定备份 ID 与 KEY-ID 的附加认证数据。 */
static cis_status_t key_backup_build_aad(cis_str_view_t backup_id,
                                          cis_str_view_t key_id,
                                          uint8_t *buffer, size_t capacity,
                                          size_t *length)
{
    static const char prefix[] = "CIS-KEY-BACKUP-V1|";
    size_t required;
    if (!key_backup_text_valid(backup_id, 36U) ||
        !key_backup_text_valid(key_id, 36U)) return CIS_ERR_INVALID_ARGUMENT;
    required = sizeof(prefix) - 1U + backup_id.len + 1U + key_id.len;
    if (required > capacity) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(buffer, prefix, sizeof(prefix) - 1U);
    memcpy(buffer + sizeof(prefix) - 1U, backup_id.data, backup_id.len);
    buffer[sizeof(prefix) - 1U + backup_id.len] = '|';
    memcpy(buffer + sizeof(prefix) + backup_id.len, key_id.data, key_id.len);
    *length = required;
    return CIS_OK;
}

/* 按固定顺序拼接备份元数据和密文，生成可重复验证的 SM3 完整性摘要输入。 */
static cis_status_t key_backup_digest_material(
    cis_str_view_t backup_id, cis_str_view_t key_id,
    cis_bytes_view_t nonce, cis_bytes_view_t tag,
    cis_bytes_view_t wrapped_key, cis_bytes_view_t ciphertext,
    uint8_t *buffer, size_t capacity, size_t *length)
{
    static const uint8_t prefix[] = "CIS-KEY-BACKUP-DIGEST-V1|";
    const size_t fields[6] = {
        backup_id.len, key_id.len, nonce.len, tag.len, wrapped_key.len, ciphertext.len
    };
    const uint8_t *parts[6] = {
        (const uint8_t *)backup_id.data, (const uint8_t *)key_id.data,
        nonce.data, tag.data, wrapped_key.data, ciphertext.data
    };
    size_t required = sizeof(prefix) - 1U + 6U * 8U;
    size_t offset = 0U;
    size_t i;
    for (i = 0U; i < 6U; ++i) {
        if (fields[i] > UINT32_MAX || fields[i] > SIZE_MAX - required)
            return CIS_ERR_BUFFER_TOO_SMALL;
        required += fields[i];
    }
    if (required > capacity) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(buffer + offset, prefix, sizeof(prefix) - 1U);
    offset += sizeof(prefix) - 1U;
    for (i = 0U; i < 6U; ++i) {
        uint64_t value = (uint64_t)fields[i];
        size_t shift;
        for (shift = 0U; shift < 8U; ++shift)
            buffer[offset++] = (uint8_t)(value >> (56U - (unsigned int)(shift * 8U)));
    }
    for (i = 0U; i < 6U; ++i) {
        if (fields[i] != 0U) memcpy(buffer + offset, parts[i], fields[i]);
        offset += fields[i];
    }
    *length = offset;
    return CIS_OK;
}

/* 准备软件密钥备份；只执行密码学操作，不在数据库事务内访问外部存储。 */
cis_status_t cis_key_backup_prepare(
    cis_crypto_engine_t *engine, cis_str_view_t key_id,
    cis_bytes_view_t backup_public_der, cis_bytes_view_t private_der,
    cis_key_backup_prepared_t *out_prepared, cis_error_t *error)
{
    uint8_t dek_data[16] = {0};
    uint8_t nonce_data[CIS_CRYPTO_GCM_NONCE_SIZE] = {0};
    uint8_t ciphertext_data[CIS_KEY_BACKUP_CIPHERTEXT_MAX] = {0};
    uint8_t tag_data[CIS_CRYPTO_GCM_TAG_SIZE] = {0};
    uint8_t wrapped_data[CIS_KEY_BACKUP_WRAPPED_KEY_MAX] = {0};
    uint8_t digest_data[32] = {0};
    uint8_t aad_data[160] = {0};
    uint8_t digest_material[CIS_KEY_BACKUP_DIGEST_INPUT_MAX] = {0};
    size_t aad_length = 0U;
    size_t digest_length = 0U;
    cis_mut_bytes_t dek = {dek_data, sizeof(dek_data), 0U};
    cis_mut_bytes_t nonce = {nonce_data, sizeof(nonce_data), 0U};
    cis_mut_bytes_t ciphertext = {ciphertext_data, sizeof(ciphertext_data), 0U};
    cis_mut_bytes_t tag = {tag_data, sizeof(tag_data), 0U};
    cis_mut_bytes_t wrapped = {wrapped_data, sizeof(wrapped_data), 0U};
    cis_mut_bytes_t digest = {digest_data, sizeof(digest_data), 0U};
    cis_status_t status;
    if (out_prepared != NULL) memset(out_prepared, 0, sizeof(*out_prepared));
    if (engine == NULL || out_prepared == NULL ||
        !key_backup_text_valid(key_id, 36U) || key_id.len != 36U ||
        backup_public_der.data == NULL || backup_public_der.len == 0U ||
        private_der.data == NULL || private_der.len == 0U ||
        private_der.len > CIS_KEY_BACKUP_CIPHERTEXT_MAX) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.prepare.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_key_id_generate(engine, &out_prepared->backup_id, error);
    if (status == CIS_OK)
        status = key_backup_build_aad(
            (cis_str_view_t){out_prepared->backup_id.value, 36U},
            key_id, aad_data, sizeof(aad_data), &aad_length);
    if (status == CIS_OK) status = cis_crypto_engine_random_bytes(engine, &dek, error);
    if (status == CIS_OK && dek.len != sizeof(dek_data)) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = cis_crypto_engine_random_bytes(engine, &nonce, error);
    if (status == CIS_OK && nonce.len != sizeof(nonce_data)) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = cis_crypto_engine_sm4_gcm_encrypt(
        engine, (cis_bytes_view_t){dek.data, dek.len},
        (cis_bytes_view_t){nonce.data, nonce.len},
        (cis_bytes_view_t){aad_data, aad_length}, private_der,
        &ciphertext, &tag, error);
    if (status == CIS_OK &&
        (ciphertext.len == 0U || ciphertext.len > sizeof(ciphertext_data) ||
         tag.len != sizeof(tag_data))) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = cis_crypto_engine_sm2_wrap(
        engine, backup_public_der, (cis_bytes_view_t){dek.data, dek.len},
        &wrapped, error);
    if (status == CIS_OK &&
        (wrapped.len == 0U || wrapped.len > sizeof(wrapped_data))) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = key_backup_digest_material(
        (cis_str_view_t){out_prepared->backup_id.value, 36U}, key_id,
        (cis_bytes_view_t){nonce.data, nonce.len},
        (cis_bytes_view_t){tag.data, tag.len},
        (cis_bytes_view_t){wrapped.data, wrapped.len},
        (cis_bytes_view_t){ciphertext.data, ciphertext.len},
        digest_material, sizeof(digest_material), &digest_length);
    if (status == CIS_OK) status = cis_crypto_engine_sm3_digest(
        engine, (cis_bytes_view_t){digest_material, digest_length}, &digest, error);
    if (status == CIS_OK && digest.len != sizeof(digest_data)) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) {
        memcpy(out_prepared->key_id, key_id.data, key_id.len);
        out_prepared->key_id[key_id.len] = '\0';
        memcpy(out_prepared->ciphertext, ciphertext.data, ciphertext.len);
        out_prepared->ciphertext_length = ciphertext.len;
        memcpy(out_prepared->wrapped_data_key, wrapped.data, wrapped.len);
        memcpy(out_prepared->content_nonce, nonce.data, nonce.len);
        memcpy(out_prepared->content_tag, tag.data, tag.len);
        memcpy(out_prepared->integrity_digest, digest.data, digest.len);
        out_prepared->record.backup_id =
            (cis_str_view_t){out_prepared->backup_id.value, 36U};
        out_prepared->record.key_id =
            (cis_str_view_t){out_prepared->key_id, key_id.len};
        out_prepared->record.storage_locator =
            (cis_str_view_t){out_prepared->backup_id.value, 36U};
        out_prepared->record.wrapped_data_key = (cis_str_view_t){
            (const char *)out_prepared->wrapped_data_key, wrapped.len};
        out_prepared->record.content_nonce = (cis_str_view_t){
            (const char *)out_prepared->content_nonce, sizeof(out_prepared->content_nonce)};
        out_prepared->record.content_tag = (cis_str_view_t){
            (const char *)out_prepared->content_tag, sizeof(out_prepared->content_tag)};
        out_prepared->record.integrity_digest = (cis_str_view_t){
            (const char *)out_prepared->integrity_digest, sizeof(out_prepared->integrity_digest)};
        out_prepared->record.lifecycle_state = (cis_str_view_t){"CREATING", 8U};
    }
    key_backup_wipe(dek_data, sizeof(dek_data));
    key_backup_wipe(nonce_data, sizeof(nonce_data));
    key_backup_wipe(ciphertext_data, sizeof(ciphertext_data));
    key_backup_wipe(tag_data, sizeof(tag_data));
    key_backup_wipe(wrapped_data, sizeof(wrapped_data));
    key_backup_wipe(digest_data, sizeof(digest_data));
    key_backup_wipe(aad_data, sizeof(aad_data));
    key_backup_wipe(digest_material, sizeof(digest_material));
    if (status != CIS_OK) {
        key_backup_wipe(out_prepared, sizeof(*out_prepared));
        if (error != NULL && error->code == CIS_OK)
            key_backup_error(error, status, "key.backup.prepare.failed");
    }
    return status;
}

/* 在调用方事务中登记 CREATING 元数据；不执行文件写入或事务提交。 */
cis_status_t cis_key_backup_insert_prepared(
    cis_db_txn_t *txn, cis_key_backup_insert_fn insert_record,
    const cis_key_backup_prepared_t *prepared, cis_error_t *error)
{
    if (txn == NULL || insert_record == NULL || prepared == NULL ||
        prepared->ciphertext_length == 0U ||
        prepared->record.lifecycle_state.data == NULL ||
        prepared->record.lifecycle_state.len != 8U ||
        memcmp(prepared->record.lifecycle_state.data, "CREATING", 8U) != 0) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.insert_prepared.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return insert_record(txn, &prepared->record, error);
}

/* 在数据库事务提交后写入密文对象；失败时元数据保持 CREATING 供恢复流程处理。 */
cis_status_t cis_key_backup_store_prepared(
    cis_key_backup_storage_t *storage,
    const cis_key_backup_prepared_t *prepared, cis_error_t *error)
{
    if (storage == NULL || storage->write == NULL || prepared == NULL ||
        prepared->ciphertext_length == 0U ||
        prepared->ciphertext_length > sizeof(prepared->ciphertext)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.store_prepared.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return storage->write(storage->context, prepared->record.storage_locator,
        (cis_bytes_view_t){prepared->ciphertext, prepared->ciphertext_length}, error);
}

/* 校验 CREATING 副本的存储密文与摘要；调用方随后再开启事务执行 ACTIVE 状态更新。 */
cis_status_t cis_key_backup_verify_storage(
    cis_crypto_engine_t *engine, cis_key_backup_storage_t *storage,
    const cis_key_backup_record_t *record, cis_error_t *error)
{
    uint8_t ciphertext_data[CIS_KEY_BACKUP_CIPHERTEXT_MAX] = {0};
    uint8_t digest_data[32] = {0};
    uint8_t digest_material[CIS_KEY_BACKUP_DIGEST_INPUT_MAX] = {0};
    cis_mut_bytes_t ciphertext = {ciphertext_data, sizeof(ciphertext_data), 0U};
    cis_mut_bytes_t digest = {digest_data, sizeof(digest_data), 0U};
    size_t digest_length = 0U;
    size_t i;
    uint8_t difference = 0U;
    cis_status_t status;
    if (engine == NULL || storage == NULL || storage->read == NULL ||
        record == NULL || !key_backup_text_valid(record->backup_id, 36U) ||
        !key_backup_text_valid(record->key_id, 36U) ||
        !key_backup_text_valid(record->storage_locator, 512U) ||
        record->content_nonce.data == NULL ||
        record->content_nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        record->content_tag.data == NULL ||
        record->content_tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
        record->wrapped_data_key.data == NULL ||
        record->wrapped_data_key.len == 0U ||
        record->wrapped_data_key.len > CIS_KEY_BACKUP_WRAPPED_KEY_MAX ||
        record->integrity_digest.data == NULL ||
        record->integrity_digest.len != sizeof(digest_data)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.verify_storage.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = storage->read(storage->context, record->storage_locator, &ciphertext, error);
    if (status == CIS_OK &&
        (ciphertext.len == 0U || ciphertext.len > sizeof(ciphertext_data)))
        status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = key_backup_digest_material(
        record->backup_id, record->key_id,
        (cis_bytes_view_t){(const uint8_t *)record->content_nonce.data, record->content_nonce.len},
        (cis_bytes_view_t){(const uint8_t *)record->content_tag.data, record->content_tag.len},
        (cis_bytes_view_t){(const uint8_t *)record->wrapped_data_key.data, record->wrapped_data_key.len},
        (cis_bytes_view_t){ciphertext.data, ciphertext.len},
        digest_material, sizeof(digest_material), &digest_length);
    if (status == CIS_OK) status = cis_crypto_engine_sm3_digest(
        engine, (cis_bytes_view_t){digest_material, digest_length}, &digest, error);
    if (status == CIS_OK && digest.len != sizeof(digest_data)) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) {
        for (i = 0U; i < sizeof(digest_data); ++i)
            difference |= (uint8_t)(digest_data[i] ^
                (uint8_t)record->integrity_digest.data[i]);
        if (difference != 0U) status = CIS_ERR_INTEGRITY;
    }
    key_backup_wipe(ciphertext_data, sizeof(ciphertext_data));
    key_backup_wipe(digest_data, sizeof(digest_data));
    key_backup_wipe(digest_material, sizeof(digest_material));
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_backup_error(error, status, "key.backup.verify_storage.failed");
    return status;
}

/* 在密文写入并验证成功后，于独立新事务中将副本激活。 */
cis_status_t cis_key_backup_activate(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error)
{
    if (txn == NULL || update_state == NULL ||
        !key_backup_text_valid(backup_id, 36U)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.activate.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return update_state(txn, backup_id, (cis_str_view_t){"CREATING", 8U},
                        (cis_str_view_t){"ACTIVE", 6U}, error);
}

/* 清除备份准备阶段的密文、封装密钥和完整性元数据暂存区。 */
void cis_key_backup_prepared_clear(cis_key_backup_prepared_t *prepared)
{
    if (prepared != NULL) key_backup_wipe(prepared, sizeof(*prepared));
}

/* 验证元数据摘要和认证标签后恢复私钥 DER；输出只在当前调用中有效。 */
cis_status_t cis_key_backup_restore(
    cis_crypto_engine_t *engine, cis_key_backup_storage_t *storage,
    const cis_key_backup_record_t *record,
    cis_bytes_view_t backup_private_der,
    cis_mut_bytes_t *private_der, cis_error_t *error)
{
    uint8_t ciphertext_data[CIS_KEY_BACKUP_CIPHERTEXT_MAX] = {0};
    uint8_t dek_data[32] = {0};
    uint8_t digest_data[32] = {0};
    uint8_t digest_material[CIS_KEY_BACKUP_DIGEST_INPUT_MAX] = {0};
    uint8_t aad_data[160] = {0};
    cis_mut_bytes_t ciphertext = {ciphertext_data, sizeof(ciphertext_data), 0U};
    cis_mut_bytes_t dek = {dek_data, sizeof(dek_data), 0U};
    cis_mut_bytes_t digest = {digest_data, sizeof(digest_data), 0U};
    cis_bytes_view_t nonce;
    cis_bytes_view_t tag;
    cis_bytes_view_t wrapped;
    size_t digest_length = 0U;
    size_t aad_length = 0U;
    size_t i;
    uint8_t difference = 0U;
    cis_status_t status;
    if (private_der != NULL && private_der->data != NULL) {
        private_der->len = 0U;
        key_backup_wipe(private_der->data, private_der->capacity);
    }
    if (engine == NULL || storage == NULL || storage->read == NULL ||
        record == NULL || private_der == NULL || private_der->data == NULL ||
        backup_private_der.data == NULL || backup_private_der.len == 0U ||
        !key_backup_text_valid(record->backup_id, 36U) ||
        !key_backup_text_valid(record->key_id, 36U) ||
        !key_backup_text_valid(record->storage_locator, 512U) ||
        record->lifecycle_state.data == NULL || record->lifecycle_state.len != 6U ||
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) != 0 ||
        record->content_nonce.data == NULL || record->content_nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        record->content_tag.data == NULL || record->content_tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
        record->wrapped_data_key.data == NULL || record->wrapped_data_key.len == 0U ||
        record->wrapped_data_key.len > CIS_KEY_BACKUP_WRAPPED_KEY_MAX ||
        record->integrity_digest.data == NULL || record->integrity_digest.len != 32U) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT, "key.backup.restore.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    nonce = (cis_bytes_view_t){(const uint8_t *)record->content_nonce.data,
                               record->content_nonce.len};
    tag = (cis_bytes_view_t){(const uint8_t *)record->content_tag.data,
                             record->content_tag.len};
    wrapped = (cis_bytes_view_t){(const uint8_t *)record->wrapped_data_key.data,
                                 record->wrapped_data_key.len};
    status = storage->read(storage->context, record->storage_locator, &ciphertext, error);
    if (status != CIS_OK) goto cleanup;
    if (ciphertext.len == 0U || ciphertext.len > CIS_KEY_BACKUP_CIPHERTEXT_MAX ||
        ciphertext.len > ciphertext.capacity || private_der->capacity < ciphertext.len) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        key_backup_error(error, status, "key.backup.restore.buffer_invalid");
        goto cleanup;
    }
    status = key_backup_digest_material(
        record->backup_id, record->key_id, nonce, tag, wrapped,
        (cis_bytes_view_t){ciphertext.data, ciphertext.len},
        digest_material, sizeof(digest_material), &digest_length);
    if (status == CIS_OK) status = cis_crypto_engine_sm3_digest(
        engine, (cis_bytes_view_t){digest_material, digest_length}, &digest, error);
    if (status != CIS_OK) goto cleanup;
    for (i = 0U; i < 32U; ++i)
        difference |= (uint8_t)(digest_data[i] ^ (uint8_t)record->integrity_digest.data[i]);
    if (difference != 0U) {
        status = CIS_ERR_INTEGRITY;
        key_backup_error(error, status, "key.backup.digest_mismatch");
        goto cleanup;
    }
    status = cis_crypto_engine_sm2_unwrap(engine, backup_private_der, wrapped, &dek, error);
    if (status != CIS_OK || dek.len != 16U) {
        if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        key_backup_error(error, status, "key.backup.dek_unwrap_failed");
        goto cleanup;
    }
    status = key_backup_build_aad(record->backup_id, record->key_id,
                                  aad_data, sizeof(aad_data), &aad_length);
    if (status == CIS_OK) status = cis_crypto_engine_sm4_gcm_decrypt(
        engine, (cis_bytes_view_t){dek.data, dek.len}, nonce,
        (cis_bytes_view_t){aad_data, aad_length},
        (cis_bytes_view_t){ciphertext.data, ciphertext.len}, tag,
        private_der, error);
cleanup:
    key_backup_wipe(ciphertext_data, sizeof(ciphertext_data));
    key_backup_wipe(dek_data, sizeof(dek_data));
    key_backup_wipe(digest_data, sizeof(digest_data));
    key_backup_wipe(digest_material, sizeof(digest_material));
    key_backup_wipe(aad_data, sizeof(aad_data));
    if (status != CIS_OK) {
        key_backup_wipe(private_der->data, private_der->capacity);
        private_der->len = 0U;
        if (error != NULL && error->code == CIS_OK)
            key_backup_error(error, status, "key.backup.restore.failed");
    }
    return status;
}

/* 在调用方事务中冻结副本，提交后才能执行外部存储删除。 */
cis_status_t cis_key_backup_begin_destroy(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error)
{
    if (txn == NULL || update_state == NULL ||
        !key_backup_text_valid(backup_id, 36U)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT, "key.backup.destroy.begin_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return update_state(txn, backup_id, (cis_str_view_t){"ACTIVE", 6U},
                        (cis_str_view_t){"DESTROYING", 10U}, error);
}

/* 在数据库事务之外幂等删除备份密文；调用前必须已提交 DESTROYING 状态。 */
cis_status_t cis_key_backup_remove_storage(
    cis_key_backup_storage_t *storage, cis_str_view_t storage_locator,
    cis_error_t *error)
{
    if (storage == NULL || storage->remove == NULL ||
        !key_backup_text_valid(storage_locator, 512U)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.destroy.remove_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return storage->remove(storage->context, storage_locator, error);
}

/* 删除成功后在独立新事务中登记 DESTROYED；数据库失败时保留可重试状态。 */
cis_status_t cis_key_backup_finish_destroy(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error)
{
    cis_status_t status;
    if (txn == NULL || update_state == NULL ||
        !key_backup_text_valid(backup_id, 36U)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.destroy.finish_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = update_state(txn, backup_id, (cis_str_view_t){"DESTROYING", 10U},
                          (cis_str_view_t){"DESTROYED", 9U}, error);
    if (status != CIS_OK) {
        key_backup_error(error, CIS_ERR_OUTCOME_UNKNOWN,
                         "key.backup.destroy.state_update_pending");
        return CIS_ERR_OUTCOME_UNKNOWN;
    }
    return CIS_OK;
}


/* 按 ID 读取已登记元数据并恢复备份私钥；元数据暂存区在返回前清理。 */
cis_status_t cis_key_backup_restore_by_id(
    cis_crypto_engine_t *engine, cis_key_backup_storage_t *storage,
    cis_db_txn_t *txn, cis_key_backup_find_fn find_record,
    cis_str_view_t backup_id, cis_bytes_view_t backup_private_der,
    cis_mut_bytes_t *private_der, cis_error_t *error)
{
    cis_key_backup_record_buffer_t record;
    cis_status_t status;
    memset(&record, 0, sizeof(record));
    if (private_der != NULL && private_der->data != NULL) {
        private_der->len = 0U;
        key_backup_wipe(private_der->data, private_der->capacity);
    }
    if (engine == NULL || storage == NULL || txn == NULL ||
        find_record == NULL || backup_id.data == NULL || backup_id.len != 36U ||
        private_der == NULL || private_der->data == NULL) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.restore_by_id.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = find_record(txn, backup_id, &record, error);
    if (status == CIS_OK)
        status = cis_key_backup_restore(engine, storage, &record.record,
                                        backup_private_der, private_der, error);
    key_backup_wipe(&record, sizeof(record));
    return status;
}


/* 确认存储对象不存在后，将创建失败副本置为 FAILED 并清除可恢复材料。 */
cis_status_t cis_key_backup_mark_creation_failed(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error)
{
    if (txn == NULL || update_state == NULL ||
        !key_backup_text_valid(backup_id, 36U)) {
        key_backup_error(error, CIS_ERR_INVALID_ARGUMENT,
                         "key.backup.creation_failed.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return update_state(txn, backup_id, (cis_str_view_t){"CREATING", 8U},
                        (cis_str_view_t){"FAILED", 6U}, error);
}
