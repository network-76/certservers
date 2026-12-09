/* 中文模块说明：密钥短事务查询、受控解封、签名验签和安全销毁应用用例。 */
#include "certservers/modules/key/application/key_service.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入清理在线保护密钥、明文私钥和密钥记录缓冲区。 */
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
        record->lifecycle_state.data == NULL || record->storage_kind.data == NULL) {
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
        record->encrypted_private_material.len == 0U ||
        record->private_material_nonce.data == NULL ||
        record->private_material_nonce.len != CIS_CRYPTO_GCM_NONCE_SIZE ||
        record->private_material_tag.data == NULL ||
        record->private_material_tag.len != CIS_CRYPTO_GCM_TAG_SIZE ||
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

/* 在短只读事务中查询密钥记录；密码操作必须在事务结束后进行。 */
cis_status_t cis_key_service_load_record(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_repository_find_fn find_record,
    cis_key_record_buffer_t *out_record, cis_error_t *error)
{
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || key_id.data == NULL || key_id.len != 36U ||
        find_record == NULL || out_record == NULL) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.load_record.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = find_record(txn, key_id, out_record, error);
    if (status != CIS_OK) {
        key_operation_wipe(out_record, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            key_operation_error(error, status, "key.load_record.failed");
    }
    return status;
}

/* 清除查询记录中的私钥密文、公钥、硬件引用和所有内部视图。 */
void cis_key_service_record_clear(cis_key_record_buffer_t *record)
{
    if (record != NULL) key_operation_wipe(record, sizeof(*record));
}

/* 解封已加载的软件签名密钥并签名；不持有数据库事务。 */
cis_status_t cis_key_service_sign_loaded(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t message,
    cis_mut_bytes_t *signature, cis_error_t *error)
{
    uint8_t online_key_data[32] = {0};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    cis_mut_bytes_t online_key = {online_key_data, sizeof(online_key_data), 0U};
    cis_mut_bytes_t private_der = {private_data, sizeof(private_data), 0U};
    cis_status_t status;
    if (signature != NULL) signature->len = 0U;
    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL || record == NULL ||
        key_id.data == NULL || key_id.len != 36U ||
        message.data == NULL || message.len == 0U ||
        signature == NULL || signature->data == NULL || signature->capacity == 0U ||
        service->online_protection_key_id.data == NULL ||
        service->online_protection_key_id.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.sign_loaded.invalid_arguments");
        if (record != NULL) cis_key_service_record_clear(record);
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_operation_validate_signing_record(
        &record->record, key_id, service->online_protection_key_id, error);
    if (status == CIS_OK)
        status = cis_online_protector_unlock(service->online_protector, &online_key, error);
    if (status == CIS_OK && online_key.len != 16U) {
        status = CIS_ERR_INTEGRITY;
        key_operation_error(error, status, "key.sign.online_key_invalid");
    }
    if (status == CIS_OK)
        status = cis_key_protection_unseal_private(
            service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
            record->record.key_id, record->record.algorithm,
            (cis_bytes_view_t){
                (const uint8_t *)record->record.encrypted_private_material.data,
                record->record.encrypted_private_material.len},
            (cis_bytes_view_t){
                (const uint8_t *)record->record.private_material_nonce.data,
                record->record.private_material_nonce.len},
            (cis_bytes_view_t){
                (const uint8_t *)record->record.private_material_tag.data,
                record->record.private_material_tag.len},
            &private_der, error);
    if (status == CIS_OK)
        status = cis_crypto_engine_sign_sm2(
            service->crypto, (cis_bytes_view_t){private_der.data, private_der.len},
            message, signature, error);
    cis_online_protector_lock(service->online_protector);
    key_operation_wipe(online_key_data, sizeof(online_key_data));
    key_operation_wipe(private_data, sizeof(private_data));
    cis_key_service_record_clear(record);
    if (status != CIS_OK) {
        key_operation_wipe(signature->data, signature->capacity);
        signature->len = 0U;
        if (error != NULL && error->code == CIS_OK)
            key_operation_error(error, status, "key.sign_loaded.failed");
    }
    return status;
}



/* 使用受控软件签名密钥创建 SM2 CSR；私钥不离开本函数的受控内存。 */
cis_status_t cis_key_service_create_sm2_csr(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t subject_der,
    cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error)
{
    uint8_t online_key_data[32] = {0};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    cis_mut_bytes_t online_key = {online_key_data, sizeof(online_key_data), 0U};
    cis_mut_bytes_t private_der = {private_data, sizeof(private_data), 0U};
    cis_status_t status;
    int unlocked = 0;
    if (csr_der != NULL) csr_der->len = 0U;
    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL || record == NULL ||
        key_id.data == NULL || key_id.len != 36U ||
        subject_der.data == NULL || subject_der.len == 0U ||
        (subject_alt_name_extension_der.data == NULL &&
         subject_alt_name_extension_der.len != 0U) ||
        csr_der == NULL || csr_der->data == NULL || csr_der->capacity == 0U ||
        service->online_protection_key_id.data == NULL ||
        service->online_protection_key_id.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.create_csr.invalid_arguments");
        if (record != NULL) cis_key_service_record_clear(record);
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_operation_validate_signing_record(
        &record->record, key_id, service->online_protection_key_id, error);
    if (status == CIS_OK) {
        status = cis_online_protector_unlock(service->online_protector,
                                             &online_key, error);
        if (status == CIS_OK) unlocked = 1;
    }
    if (status == CIS_OK && online_key.len != 16U) {
        status = CIS_ERR_INTEGRITY;
        key_operation_error(error, status, "key.create_csr.online_key_invalid");
    }
    if (status == CIS_OK)
        status = cis_key_protection_unseal_private(
            service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
            record->record.key_id, record->record.algorithm,
            (cis_bytes_view_t){
                (const uint8_t *)record->record.encrypted_private_material.data,
                record->record.encrypted_private_material.len},
            (cis_bytes_view_t){
                (const uint8_t *)record->record.private_material_nonce.data,
                record->record.private_material_nonce.len},
            (cis_bytes_view_t){
                (const uint8_t *)record->record.private_material_tag.data,
                record->record.private_material_tag.len},
            &private_der, error);
    if (status == CIS_OK)
        status = cis_crypto_engine_create_sm2_csr(
            service->crypto, (cis_bytes_view_t){private_der.data, private_der.len},
            subject_der, subject_alt_name_extension_der, csr_der, error);
    if (unlocked) cis_online_protector_lock(service->online_protector);
    key_operation_wipe(online_key_data, sizeof(online_key_data));
    key_operation_wipe(private_data, sizeof(private_data));
    cis_key_service_record_clear(record);
    if (status != CIS_OK) {
        key_operation_wipe(csr_der->data, csr_der->capacity);
        csr_der->len = 0U;
        if (error != NULL && error->code == CIS_OK)
            key_operation_error(error, status, "key.create_csr.failed");
    }
    return status;
}

/* 使用受控软件签发者密钥签发 SM2 X.509 v3 证书，不向调用方暴露私钥 DER。 */
cis_status_t cis_key_service_issue_sm2_certificate(
    cis_key_service_t *service, cis_str_view_t issuer_key_id,
    cis_key_record_buffer_t *issuer_record,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error)
{
    uint8_t online_key_data[32] = {0};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    cis_mut_bytes_t online_key = {online_key_data, sizeof(online_key_data), 0U};
    cis_mut_bytes_t private_der = {private_data, sizeof(private_data), 0U};
    cis_status_t status;
    int unlocked = 0;
    if (certificate_der != NULL) certificate_der->len = 0U;
    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL || issuer_record == NULL ||
        issuer_key_id.data == NULL || issuer_key_id.len != 36U ||
        request == NULL || certificate_der == NULL ||
        certificate_der->data == NULL || certificate_der->capacity == 0U ||
        service->online_protection_key_id.data == NULL ||
        service->online_protection_key_id.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.issue_certificate.invalid_arguments");
        if (issuer_record != NULL) cis_key_service_record_clear(issuer_record);
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_operation_validate_signing_record(
        &issuer_record->record, issuer_key_id,
        service->online_protection_key_id, error);
    if (status == CIS_OK) {
        status = cis_online_protector_unlock(service->online_protector,
                                             &online_key, error);
        if (status == CIS_OK) unlocked = 1;
    }
    if (status == CIS_OK && online_key.len != 16U) {
        status = CIS_ERR_INTEGRITY;
        key_operation_error(error, status, "key.issue_certificate.online_key_invalid");
    }
    if (status == CIS_OK)
        status = cis_key_protection_unseal_private(
            service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
            issuer_record->record.key_id, issuer_record->record.algorithm,
            (cis_bytes_view_t){
                (const uint8_t *)issuer_record->record.encrypted_private_material.data,
                issuer_record->record.encrypted_private_material.len},
            (cis_bytes_view_t){
                (const uint8_t *)issuer_record->record.private_material_nonce.data,
                issuer_record->record.private_material_nonce.len},
            (cis_bytes_view_t){
                (const uint8_t *)issuer_record->record.private_material_tag.data,
                issuer_record->record.private_material_tag.len},
            &private_der, error);
    if (status == CIS_OK)
        status = cis_crypto_engine_issue_x509_sm2(
            service->crypto, (cis_bytes_view_t){private_der.data, private_der.len},
            request, certificate_der, error);
    if (unlocked) cis_online_protector_lock(service->online_protector);
    key_operation_wipe(online_key_data, sizeof(online_key_data));
    key_operation_wipe(private_data, sizeof(private_data));
    cis_key_service_record_clear(issuer_record);
    if (status != CIS_OK) {
        key_operation_wipe(certificate_der->data, certificate_der->capacity);
        certificate_der->len = 0U;
        if (error != NULL && error->code == CIS_OK)
            key_operation_error(error, status, "key.issue_certificate.failed");
    }
    return status;
}

/* 使用已加载密钥记录中的公开材料验签；不需要在线保护密钥或数据库事务。 */
cis_status_t cis_key_service_verify_loaded(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t message,
    cis_bytes_view_t signature, cis_error_t *error)
{
    cis_status_t status = CIS_OK;
    if (service == NULL || service->crypto == NULL || record == NULL ||
        key_id.data == NULL || key_id.len != 36U ||
        message.data == NULL || message.len == 0U ||
        signature.data == NULL || signature.len == 0U) {
        key_operation_error(error, CIS_ERR_INVALID_ARGUMENT,
                            "key.verify_loaded.invalid_arguments");
        if (record != NULL) cis_key_service_record_clear(record);
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (record->record.key_id.data == NULL ||
        record->record.key_id.len != key_id.len ||
        memcmp(record->record.key_id.data, key_id.data, key_id.len) != 0 ||
        record->record.lifecycle_state.data == NULL ||
        record->record.lifecycle_state.len != 6U ||
        memcmp(record->record.lifecycle_state.data, "ACTIVE", 6U) != 0) {
        status = CIS_ERR_INVALID_STATE;
        key_operation_error(error, status, "key.verify.key_not_active");
    }
    if (status == CIS_OK &&
        (record->record.algorithm.data == NULL ||
         record->record.algorithm.len != 3U ||
         memcmp(record->record.algorithm.data, "SM2", 3U) != 0 ||
         record->record.key_usage.data == NULL ||
         record->record.key_usage.len != 4U ||
         memcmp(record->record.key_usage.data, "SIGN", 4U) != 0 ||
         record->record.public_material.data == NULL ||
         record->record.public_material.len == 0U)) {
        status = CIS_ERR_PERMISSION_DENIED;
        key_operation_error(error, status, "key.verify.usage_mismatch");
    }
    if (status == CIS_OK)
        status = cis_crypto_engine_verify_sm2(
            service->crypto,
            (cis_bytes_view_t){
                (const uint8_t *)record->record.public_material.data,
                record->record.public_material.len},
            message, signature, error);
    cis_key_service_record_clear(record);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_operation_error(error, status, "key.verify_loaded.failed");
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
        find_record == NULL || check_preconditions == NULL || destroy_material == NULL) {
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
    if (status == CIS_OK) status = check_preconditions(txn, key_id, error);
    if (status == CIS_OK)
        status = destroy_material(txn, key_id, (cis_str_view_t){"ACTIVE", 6U}, error);
    cis_key_service_record_clear(&record);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_operation_error(error, status, "key.destroy.failed");
    return status;
}
