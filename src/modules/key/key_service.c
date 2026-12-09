/* 中文模块说明：软件密钥生成准备与持久化分离；密码操作不占用数据库事务。 */
#include "certservers/modules/key/application/key_service.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入擦除在线保护密钥和明文私钥。 */
static void key_service_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不泄漏密钥内容的稳定错误键。 */
static void key_service_error(cis_error_t *error, cis_status_t status,
                              const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验不超过数据库字段边界的文本视图。 */
static int key_service_text_valid(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 生成软件 SM2 密钥并在数据库事务外完成私钥保护，返回待登记元数据。 */
cis_status_t cis_key_service_prepare_software_sm2(
    cis_key_service_t *service, cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_prepared_t *out_prepared, cis_error_t *error)
{
    uint8_t private_buffer[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    uint8_t public_buffer[CIS_CRYPTO_SM2_PUBLIC_DER_MAX] = {0};
    uint8_t ciphertext_buffer[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    uint8_t nonce_buffer[CIS_CRYPTO_GCM_NONCE_SIZE] = {0};
    uint8_t tag_buffer[CIS_CRYPTO_GCM_TAG_SIZE] = {0};
    uint8_t online_key_buffer[32] = {0};
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, usage};
    cis_crypto_key_material_t material;
    cis_key_sealed_material_t sealed;
    cis_mut_bytes_t online_key = {online_key_buffer, sizeof(online_key_buffer), 0U};
    cis_status_t status;
    if (out_prepared != NULL) memset(out_prepared, 0, sizeof(*out_prepared));
    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL ||
        !key_service_text_valid(service->online_protection_key_id, 36U) ||
        (usage != CIS_CRYPTO_KEY_USAGE_SIGN && usage != CIS_CRYPTO_KEY_USAGE_ENCRYPT) ||
        !key_service_text_valid(owner_object_type, 48U) ||
        !key_service_text_valid(owner_object_id, 128U) ||
        out_prepared == NULL) {
        key_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                          "key.prepare.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    material.private_der = (cis_mut_bytes_t){private_buffer, sizeof(private_buffer), 0U};
    material.public_der = (cis_mut_bytes_t){public_buffer, sizeof(public_buffer), 0U};
    sealed.ciphertext = (cis_mut_bytes_t){ciphertext_buffer, sizeof(ciphertext_buffer), 0U};
    sealed.nonce = (cis_mut_bytes_t){nonce_buffer, sizeof(nonce_buffer), 0U};
    sealed.tag = (cis_mut_bytes_t){tag_buffer, sizeof(tag_buffer), 0U};

    status = cis_key_id_generate(service->crypto, &out_prepared->key_id, error);
    if (status == CIS_OK)
        status = cis_online_protector_unlock(service->online_protector,
                                             &online_key, error);
    if (status == CIS_OK && online_key.len != 16U) {
        status = CIS_ERR_INTEGRITY;
        key_service_error(error, status, "key.prepare.online_key_invalid");
    }
    if (status == CIS_OK)
        status = cis_crypto_engine_generate_sm2(service->crypto, &spec, &material, error);
    if (status == CIS_OK &&
        (material.private_der.len == 0U ||
         material.private_der.len > material.private_der.capacity ||
         material.public_der.len == 0U ||
         material.public_der.len > material.public_der.capacity)) {
        status = CIS_ERR_INTEGRITY;
        key_service_error(error, status, "key.prepare.generated_material_invalid");
    }
    if (status == CIS_OK)
        status = cis_key_protection_seal_private(
            service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
            (cis_str_view_t){out_prepared->key_id.value, 36U},
            (cis_str_view_t){"SM2", 3U},
            (cis_bytes_view_t){material.private_der.data, material.private_der.len},
            &sealed, error);
    if (status == CIS_OK &&
        (sealed.ciphertext.len == 0U ||
         sealed.ciphertext.len > sizeof(out_prepared->encrypted_private_material) ||
         sealed.nonce.len != sizeof(out_prepared->private_material_nonce) ||
         sealed.tag.len != sizeof(out_prepared->private_material_tag))) {
        status = CIS_ERR_INTEGRITY;
        key_service_error(error, status, "key.prepare.sealed_material_invalid");
    }
    if (status == CIS_OK) {
        memcpy(out_prepared->owner_object_type, owner_object_type.data, owner_object_type.len);
        out_prepared->owner_object_type[owner_object_type.len] = '\0';
        memcpy(out_prepared->owner_object_id, owner_object_id.data, owner_object_id.len);
        out_prepared->owner_object_id[owner_object_id.len] = '\0';
        memcpy(out_prepared->protection_key_id, service->online_protection_key_id.data,
               service->online_protection_key_id.len);
        out_prepared->protection_key_id[service->online_protection_key_id.len] = '\0';
        memcpy(out_prepared->public_material, material.public_der.data, material.public_der.len);
        memcpy(out_prepared->encrypted_private_material, sealed.ciphertext.data, sealed.ciphertext.len);
        memcpy(out_prepared->private_material_nonce, sealed.nonce.data, sealed.nonce.len);
        memcpy(out_prepared->private_material_tag, sealed.tag.data, sealed.tag.len);
        out_prepared->record.key_id =
            (cis_str_view_t){out_prepared->key_id.value, 36U};
        out_prepared->record.algorithm = (cis_str_view_t){"SM2", 3U};
        out_prepared->record.key_usage = usage == CIS_CRYPTO_KEY_USAGE_SIGN
            ? (cis_str_view_t){"SIGN", 4U} : (cis_str_view_t){"ENCRYPT", 7U};
        out_prepared->record.protection_mode = (cis_str_view_t){"SOFTWARE", 8U};
        out_prepared->record.storage_kind = (cis_str_view_t){"SOFTWARE", 8U};
        out_prepared->record.lifecycle_state = (cis_str_view_t){"ACTIVE", 6U};
        out_prepared->record.owner_object_type =
            (cis_str_view_t){out_prepared->owner_object_type, owner_object_type.len};
        out_prepared->record.owner_object_id =
            (cis_str_view_t){out_prepared->owner_object_id, owner_object_id.len};
        out_prepared->record.public_material =
            (cis_str_view_t){(const char *)out_prepared->public_material, material.public_der.len};
        out_prepared->record.encrypted_private_material =
            (cis_str_view_t){(const char *)out_prepared->encrypted_private_material, sealed.ciphertext.len};
        out_prepared->record.private_material_nonce =
            (cis_str_view_t){(const char *)out_prepared->private_material_nonce, sealed.nonce.len};
        out_prepared->record.private_material_tag =
            (cis_str_view_t){(const char *)out_prepared->private_material_tag, sealed.tag.len};
        out_prepared->record.protection_key_id =
            (cis_str_view_t){out_prepared->protection_key_id, service->online_protection_key_id.len};
    }
    cis_online_protector_lock(service->online_protector);
    key_service_wipe(private_buffer, sizeof(private_buffer));
    key_service_wipe(online_key_buffer, sizeof(online_key_buffer));
    key_service_wipe(ciphertext_buffer, sizeof(ciphertext_buffer));
    key_service_wipe(nonce_buffer, sizeof(nonce_buffer));
    key_service_wipe(tag_buffer, sizeof(tag_buffer));
    key_service_wipe(public_buffer, sizeof(public_buffer));
    if (status != CIS_OK) {
        key_service_wipe(out_prepared, sizeof(*out_prepared));
        if (error != NULL && error->code == CIS_OK)
            key_service_error(error, status, "key.prepare.failed");
    }
    return status;
}

/* 创建软件 SM2 密钥；密钥生成和私钥保护在数据库事务外完成。 */
cis_status_t cis_key_service_create_software_sm2(
    cis_db_t *database, cis_key_service_t *service,
    cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_key_id_text_t *out_key_id, cis_error_t *error)
{
    cis_key_prepared_t prepared;
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (out_key_id != NULL) memset(out_key_id, 0, sizeof(*out_key_id));
    memset(&prepared, 0, sizeof(prepared));
    if (database == NULL || service == NULL || insert_record == NULL ||
        out_key_id == NULL) {
        key_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                          "key.create.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_key_service_prepare_software_sm2(
        service, usage, owner_object_type, owner_object_id, &prepared, error);
    if (status != CIS_OK) return status;
    *out_key_id = prepared.key_id;
    status = cis_db_txn_begin(database, &options, &txn, error);
    if (status == CIS_OK)
        status = cis_key_service_persist_prepared(txn, insert_record, &prepared, error);
    if (status != CIS_OK) {
        if (txn != NULL) {
            (void)cis_db_txn_rollback(txn, error);
            cis_db_txn_destroy(txn);
        }
        cis_key_service_prepared_clear(&prepared);
        return status;
    }
    status = cis_db_txn_commit(txn, error);
    cis_db_txn_destroy(txn);
    cis_key_service_prepared_clear(&prepared);
    if (status != CIS_OK) {
        key_service_error(error, CIS_ERR_OUTCOME_UNKNOWN,
                          "key.create.commit_outcome_unknown");
        return CIS_ERR_OUTCOME_UNKNOWN;
    }
    return CIS_OK;
}

/* 在调用方事务中登记已准备好的密钥元数据；不调用密码提供者或秘密来源。 */
cis_status_t cis_key_service_persist_prepared(
    cis_db_txn_t *txn, cis_key_repository_insert_fn insert_record,
    const cis_key_prepared_t *prepared, cis_error_t *error)
{
    if (txn == NULL || insert_record == NULL || prepared == NULL ||
        prepared->record.key_id.data == NULL ||
        prepared->record.key_id.len != 36U ||
        prepared->record.algorithm.data == NULL ||
        prepared->record.algorithm.len != 3U ||
        prepared->record.encrypted_private_material.data == NULL ||
        prepared->record.encrypted_private_material.len == 0U ||
        prepared->record.encrypted_private_material.len >
            sizeof(prepared->encrypted_private_material) ||
        prepared->record.private_material_nonce.len != 12U ||
        prepared->record.private_material_tag.len != 16U) {
        key_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                          "key.persist_prepared.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return insert_record(txn, &prepared->record, error);
}

/* 清除准备对象中的密文、公钥和内部视图，防止缓冲区跨任务复用。 */
void cis_key_service_prepared_clear(cis_key_prepared_t *prepared)
{
    if (prepared != NULL) key_service_wipe(prepared, sizeof(*prepared));
}
