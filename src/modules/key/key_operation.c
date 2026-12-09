/* 中文模块说明：密钥读取、用途校验、受控解封、签名和公开验签应用用例。 */
#include "certservers/modules/key/application/key_service.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入清理在线保护密钥和明文私钥。 */
static void key_operation_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不包含密钥内容的稳定错误键。 */
static void key_operation_error(cis_error_t *error, cis_status_t status,
                                const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 检查查询结果是否为可用的软件 SM2 签名密钥。 */
static cis_status_t key_operation_validate_signing_record(
    const cis_key_record_t *record, cis_str_view_t expected_key_id,
    cis_str_view_t expected_protection_key_id, cis_error_t *error)
{
    if (record == NULL || record->key_id.data == NULL ||
        record->key_id.len != expected_key_id.len ||
        memcmp(record->key_id.data, expected_key_id.data, expected_key_id.len) != 0 ||
        record->algorithm.data == NULL || record->key_usage.data == NULL ||
        record->lifecycle_state.data == NULL ||
        record->storage_kind.data == NULL) {
        key_operation_error(error, CIS_ERR_INTEGRITY, "key.operation.record_invalid");
        return CIS_ERR_INTEGRITY;
    }
    if (record->lifecycle_state.len != 6U ||
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) != 0) {
        key_operation_error(error, CIS_ERR_INVALID_STATE, "key.operation.key_not_active");
        return CIS_ERR_INVALID_STATE;
    }
    if (record->algorithm.len != 3U ||
        memcmp(record->algorithm.data, "SM2", 3U) != 0 ||
        record->key_usage.len != 4U ||
        memcmp(record->key_usage.data, "SIGN", 4U) != 0) {
        key_operation_error(error, CIS_ERR_PERMISSION_DENIED, "key.operation.usage_mismatch");
        return CIS_ERR_PERMISSION_DENIED;
    }
    if (record->storage_kind.len != 8U ||
        memcmp(record->storage_kind.data, "SOFTWARE", 8U) != 0 ||
        record->protection_mode.data == NULL ||
        record->protection_mode.len != 8U ||
        memcmp(record->protection_mode.data, "SOFTWARE", 8U) != 0 ||
        record->encrypted_private_material.data == NULL ||
        record->private_material_nonce.data == NULL ||
        record->private_material_tag.data == NULL ||
        record->protection_key_id.data == NULL ||
        record->protection_key_id.len != expected_protection_key_id.len ||
        memcmp(record->protection_key_id.data, expected_protection_key_id.data,
               expected_protection_key_id.len) != 0) {
        key_operation_error(error, CIS_ERR_UNSUPPORTED,
                            "key.operation.protection_mode_unsupported");
        return CIS_ERR_UNSUPPORTED;
    }
    return CIS_OK;
}

/* 自动生成不可复用的 KEY-ID，并在同一业务事务中创建密钥对象。 */
cis_status_t cis_key_service_generate_software_sm2_auto(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_key_id_text_t *out_key_id, cis_error_t *error)
{
    cis_key_id_text_t generated;
    cis_status_t status;
    if (out_key_id != NULL) memset(out_key_id, 0, sizeof(*out_key_id));
    if (service == NULL || service->crypto == NULL || out_key_id == NULL) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.generate.auto.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(&generated, 0, sizeof(generated));
    status = cis_key_id_generate(service->crypto, &generated, error);
    if (status == CIS_OK) {
        status = cis_key_service_generate_software_sm2(
            service, txn, (cis_str_view_t){generated.value, 36U}, usage,
            owner_object_type, owner_object_id, insert_record, error);
    }
    if (status == CIS_OK) *out_key_id = generated;
    else memset(&generated, 0, sizeof(generated));
    return status;
}

/* 解封软件私钥并执行签名；数据库查询和签名均在调用方事务边界内完成。 */
cis_status_t cis_key_service_sign(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_key_repository_find_fn find_record,
    cis_bytes_view_t message, cis_mut_bytes_t *signature, cis_error_t *error)
{
    cis_key_record_buffer_t record;
    uint8_t online_key_data[32] = {0};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    cis_mut_bytes_t online_key = {online_key_data, sizeof(online_key_data), 0U};
    cis_mut_bytes_t private_der = {private_data, sizeof(private_data), 0U};
    cis_status_t status;
    if (signature != NULL) signature->len = 0U;
    memset(&record, 0, sizeof(record));
    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL || txn == NULL ||
        find_record == NULL || key_id.data == NULL || key_id.len != 36U ||
        message.data == NULL || message.len == 0U ||
        signature == NULL || signature->data == NULL ||
        signature->capacity == 0U ||
        service->online_protection_key_id.data == NULL ||
        service->online_protection_key_id.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.sign.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = find_record(txn, key_id, &record, error);
    if (status == CIS_OK)
        status = key_operation_validate_signing_record(
            &record.record, key_id, service->online_protection_key_id, error);
    if (status == CIS_OK)
        status = cis_online_protector_unlock(service->online_protector,
                                             &online_key, error);
    if (status == CIS_OK && online_key.len != 16U) {
        status = CIS_ERR_INTEGRITY;
        key_operation_error(error, status, "key.sign.online_key_invalid");
    }
    if (status == CIS_OK)
        status = cis_key_protection_unseal_private(
            service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
            record.record.key_id, record.record.algorithm,
            (cis_bytes_view_t){
                (const uint8_t *)record.record.encrypted_private_material.data,
                record.record.encrypted_private_material.len},
            (cis_bytes_view_t){
                (const uint8_t *)record.record.private_material_nonce.data,
                record.record.private_material_nonce.len},
            (cis_bytes_view_t){
                (const uint8_t *)record.record.private_material_tag.data,
                record.record.private_material_tag.len},
            &private_der, error);
    if (status == CIS_OK)
        status = cis_crypto_engine_sign_sm2(
            service->crypto, (cis_bytes_view_t){private_der.data, private_der.len},
            message, signature, error);
    cis_online_protector_lock(service == NULL ? NULL : service->online_protector);
    key_operation_wipe(online_key_data, sizeof(online_key_data));
    key_operation_wipe(private_data, sizeof(private_data));
    if (status != CIS_OK) {
        key_operation_wipe(signature->data, signature->capacity);
        signature->len = 0U;
        if (error != NULL && error->code == CIS_OK)
            key_operation_error(error, status, "key.sign.failed");
    }
    key_operation_wipe(&record, sizeof(record));
    return status;
}

/* 查询活动签名密钥的公开材料并验证签名；无需解锁在线保护密钥。 */
cis_status_t cis_key_service_verify(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_key_repository_find_fn find_record,
    cis_bytes_view_t message, cis_bytes_view_t signature, cis_error_t *error)
{
    cis_key_record_buffer_t record;
    cis_status_t status;
    memset(&record, 0, sizeof(record));
    if (service == NULL || service->crypto == NULL || txn == NULL ||
        find_record == NULL || key_id.data == NULL || key_id.len != 36U ||
        message.data == NULL || message.len == 0U ||
        signature.data == NULL || signature.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.verify.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = find_record(txn, key_id, &record, error);
    if (status == CIS_OK &&
        (record.record.key_id.data == NULL ||
         record.record.key_id.len != key_id.len ||
         memcmp(record.record.key_id.data, key_id.data, key_id.len) != 0 ||
         record.record.lifecycle_state.data == NULL ||
         record.record.lifecycle_state.len != 6U ||
         memcmp(record.record.lifecycle_state.data, "ACTIVE", 6U) != 0)) {
        status = CIS_ERR_INVALID_STATE;
        key_operation_error(error, status, "key.verify.key_not_active");
    }
    if (status == CIS_OK &&
        (record.record.algorithm.data == NULL ||
         record.record.algorithm.len != 3U ||
         memcmp(record.record.algorithm.data, "SM2", 3U) != 0 ||
         record.record.key_usage.data == NULL ||
         record.record.key_usage.len != 4U ||
         memcmp(record.record.key_usage.data, "SIGN", 4U) != 0 ||
         record.record.public_material.data == NULL ||
         record.record.public_material.len == 0U)) {
        status = CIS_ERR_PERMISSION_DENIED;
        key_operation_error(error, status, "key.verify.usage_mismatch");
    }
    if (status == CIS_OK)
        status = cis_crypto_engine_verify_sm2(
            service->crypto,
            (cis_bytes_view_t){
                (const uint8_t *)record.record.public_material.data,
                record.record.public_material.len},
            message, signature, error);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_operation_error(error, status, "key.verify.failed");
    key_operation_wipe(&record, sizeof(record));
    return status;
}


/* 完成销毁前置核验后清除软件私钥密文；授权与审计由调用方事务统一承担。 */
cis_status_t cis_key_service_destroy_software(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_repository_find_fn find_record,
    cis_key_destroy_precondition_fn check_preconditions,
    cis_key_repository_destroy_fn destroy_material,
    cis_error_t *error)
{
    cis_key_record_buffer_t record;
    cis_status_t status;
    memset(&record, 0, sizeof(record));
    if (txn == NULL || key_id.data == NULL || key_id.len != 36U ||
        find_record == NULL || check_preconditions == NULL ||
        destroy_material == NULL) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.destroy.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = find_record(txn, key_id, &record, error);
    if (status == CIS_OK &&
        (record.record.key_id.data == NULL ||
         record.record.key_id.len != key_id.len ||
         memcmp(record.record.key_id.data, key_id.data, key_id.len) != 0 ||
         record.record.lifecycle_state.data == NULL ||
         record.record.lifecycle_state.len != 6U ||
         memcmp(record.record.lifecycle_state.data, "ACTIVE", 6U) != 0)) {
        status = CIS_ERR_INVALID_STATE;
        key_operation_error(error, status, "key.destroy.key_not_active");
    }
    if (status == CIS_OK &&
        (record.record.storage_kind.data == NULL ||
         record.record.storage_kind.len != 8U ||
         memcmp(record.record.storage_kind.data, "SOFTWARE", 8U) != 0)) {
        status = CIS_ERR_UNSUPPORTED;
        key_operation_error(error, status, "key.destroy.hardware_requires_device");
    }
    if (status == CIS_OK)
        status = check_preconditions(txn, key_id, error);
    if (status == CIS_OK)
        status = destroy_material(txn, key_id,
                                  (cis_str_view_t){"ACTIVE", 6U}, error);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_operation_error(error, status, "key.destroy.failed");
    key_operation_wipe(&record, sizeof(record));
    return status;
}
