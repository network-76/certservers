/* 中文模块说明：编排软件 SM2 密钥生成、在线解锁、SM4-GCM 保护和元数据入库。 */
#include "certservers/modules/key/application/key_service.h"
#include "certservers/common/bytes.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 写入擦除密钥材料，避免编译器删除清理操作。 */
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

/* 生成软件 SM2 密钥；私钥只在栈上受控缓冲区短暂存在，入库前必须完成认证加密。 */
cis_status_t cis_key_service_generate_software_sm2(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_error_t *error)
{
    uint8_t private_buffer[CIS_CRYPTO_SM2_PRIVATE_DER_MAX];
    uint8_t public_buffer[CIS_CRYPTO_SM2_PUBLIC_DER_MAX];
    uint8_t ciphertext_buffer[CIS_CRYPTO_SM2_PRIVATE_DER_MAX];
    uint8_t nonce_buffer[CIS_CRYPTO_GCM_NONCE_SIZE];
    uint8_t tag_buffer[CIS_CRYPTO_GCM_TAG_SIZE];
    uint8_t online_key_buffer[32];
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, usage};
    cis_crypto_key_material_t material;
    cis_key_sealed_material_t sealed;
    cis_mut_bytes_t online_key = {online_key_buffer, sizeof(online_key_buffer), 0U};
    cis_key_record_t record;
    cis_status_t status;

    if (service == NULL || service->crypto == NULL ||
        service->online_protector == NULL || service->online_protection_key_id.data == NULL ||
        service->online_protection_key_id.len == 0U || txn == NULL || insert_record == NULL ||
        key_id.data == NULL || key_id.len == 0U ||
        (usage != CIS_CRYPTO_KEY_USAGE_SIGN && usage != CIS_CRYPTO_KEY_USAGE_ENCRYPT) ||
        owner_object_type.data == NULL || owner_object_type.len == 0U ||
        owner_object_id.data == NULL || owner_object_id.len == 0U) {
        key_service_error(error, CIS_ERR_INVALID_ARGUMENT, "key.generate.arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(private_buffer, 0, sizeof(private_buffer));
    memset(public_buffer, 0, sizeof(public_buffer));
    memset(ciphertext_buffer, 0, sizeof(ciphertext_buffer));
    memset(online_key_buffer, 0, sizeof(online_key_buffer));
    material.private_der = (cis_mut_bytes_t){private_buffer, sizeof(private_buffer), 0U};
    material.public_der = (cis_mut_bytes_t){public_buffer, sizeof(public_buffer), 0U};
    sealed.ciphertext = (cis_mut_bytes_t){ciphertext_buffer, sizeof(ciphertext_buffer), 0U};
    sealed.nonce = (cis_mut_bytes_t){nonce_buffer, sizeof(nonce_buffer), 0U};
    sealed.tag = (cis_mut_bytes_t){tag_buffer, sizeof(tag_buffer), 0U};

    status = cis_online_protector_unlock(service->online_protector, &online_key, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_generate_sm2(service->crypto, &spec, &material, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_key_protection_seal_private(
        service->crypto, (cis_bytes_view_t){online_key.data, online_key.len},
        key_id, (cis_str_view_t){"SM2", 3U},
        (cis_bytes_view_t){material.private_der.data, material.private_der.len},
        &sealed, error);
    if (status != CIS_OK) goto cleanup;

    memset(&record, 0, sizeof(record));
    record.key_id = key_id;
    record.algorithm = (cis_str_view_t){"SM2", 3U};
    record.key_usage = usage == CIS_CRYPTO_KEY_USAGE_SIGN
        ? (cis_str_view_t){"SIGN", 4U} : (cis_str_view_t){"ENCRYPT", 7U};
    record.protection_mode = (cis_str_view_t){"SOFTWARE", 8U};
    record.storage_kind = (cis_str_view_t){"SOFTWARE", 8U};
    record.lifecycle_state = (cis_str_view_t){"ACTIVE", 6U};
    record.owner_object_type = owner_object_type;
    record.owner_object_id = owner_object_id;
    record.public_material = (cis_str_view_t){(const char *)material.public_der.data,
                                               material.public_der.len};
    record.encrypted_private_material = (cis_str_view_t){(const char *)sealed.ciphertext.data,
                                                          sealed.ciphertext.len};
    record.private_material_nonce = (cis_str_view_t){(const char *)sealed.nonce.data,
                                                      sealed.nonce.len};
    record.private_material_tag = (cis_str_view_t){(const char *)sealed.tag.data,
                                                    sealed.tag.len};
    record.protection_key_id = service->online_protection_key_id;
    status = insert_record(txn, &record, error);

cleanup:
    cis_online_protector_lock(service == NULL ? NULL : service->online_protector);
    key_service_wipe(private_buffer, sizeof(private_buffer));
    key_service_wipe(online_key_buffer, sizeof(online_key_buffer));
    key_service_wipe(ciphertext_buffer, sizeof(ciphertext_buffer));
    key_service_wipe(nonce_buffer, sizeof(nonce_buffer));
    key_service_wipe(tag_buffer, sizeof(tag_buffer));
    key_service_wipe(public_buffer, sizeof(public_buffer));
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_service_error(error, status, "key.generate.failed");
    return status;
}
