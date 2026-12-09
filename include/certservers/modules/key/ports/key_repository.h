/* 中文接口说明：密钥元数据 Repository；事务由应用用例拥有，接口不保存或返回明文私钥。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_KEY_REPOSITORY_H
#define CERTSERVERS_MODULES_KEY_PORTS_KEY_REPOSITORY_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_str_view_t key_id;
    cis_str_view_t algorithm;
    cis_str_view_t key_usage;
    cis_str_view_t protection_mode;
    cis_str_view_t storage_kind;
    cis_str_view_t lifecycle_state;
    cis_str_view_t owner_object_type;
    cis_str_view_t owner_object_id;
    cis_str_view_t public_material;
    cis_str_view_t encrypted_private_material;
    cis_str_view_t private_material_nonce;
    cis_str_view_t private_material_tag;
    cis_str_view_t protection_key_id;
    cis_str_view_t hardware_key_ref;
} cis_key_record_t;

typedef struct {
    cis_key_record_t record;
    char key_id[37];
    char algorithm[33];
    char key_usage[33];
    char protection_mode[17];
    char storage_kind[17];
    char lifecycle_state[25];
    char owner_object_type[49];
    char owner_object_id[129];
    char protection_key_id[65];
    uint8_t public_material[1024];
    uint8_t encrypted_private_material[4096];
    uint8_t private_material_nonce[12];
    uint8_t private_material_tag[16];
    uint8_t hardware_key_ref[512];
} cis_key_record_buffer_t;

/* 按唯一 KEY-ID 查询密钥元数据并复制到调用方缓冲区；不解封私钥。 */
cis_status_t cis_key_repository_find(cis_db_txn_t *txn, cis_str_view_t key_id,
                                     cis_key_record_buffer_t *out_record,
                                     cis_error_t *error);
typedef struct {
    cis_str_view_t key_id;
    cis_str_view_t algorithm;
    cis_str_view_t key_usage;
    cis_str_view_t protection_mode;
    cis_str_view_t storage_kind;
    cis_str_view_t lifecycle_state;
    cis_str_view_t owner_object_type;
    cis_str_view_t owner_object_id;
    char key_id_buffer[37];
    char algorithm_buffer[33];
    char key_usage_buffer[33];
    char protection_mode_buffer[17];
    char storage_kind_buffer[17];
    char lifecycle_state_buffer[25];
    char owner_object_type_buffer[49];
    char owner_object_id_buffer[129];
} cis_key_list_record_t;

/* 按 KEY-ID 查询非敏感摘要；不读取私钥密文、保护密钥 ID 和硬件句柄。 */
cis_status_t cis_key_repository_find_summary(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_list_record_t *out_record, cis_error_t *error);
/* 在写事务中锁定密钥对象摘要，串行化备份创建与密钥销毁冻结。 */
cis_status_t cis_key_repository_find_summary_for_update(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_list_record_t *out_record, cis_error_t *error);
/* 分页列出密钥管理摘要；不读取或返回私钥密文、保护密钥 ID 和硬件句柄。 */
cis_status_t cis_key_repository_list(
    cis_db_txn_t *txn, cis_str_view_t key_usage, cis_str_view_t lifecycle_state,
    uint64_t offset, cis_key_list_record_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error);

/* 插入密钥元数据；key_id 必须为新生成且从未使用的标识。 */
typedef cis_status_t (*cis_key_repository_insert_fn)(
    cis_db_txn_t *txn, const cis_key_record_t *record, cis_error_t *error);

cis_status_t cis_key_repository_insert(cis_db_txn_t *txn,
                                       const cis_key_record_t *record,
                                       cis_error_t *error);
/* 原子更新密钥生命周期状态；调用方必须先执行授权与状态机校验。 */
cis_status_t cis_key_repository_update_state(cis_db_txn_t *txn,
                                              cis_str_view_t key_id,
                                              cis_str_view_t expected_state,
                                              cis_str_view_t new_state,
                                              cis_error_t *error);
/* 在前置检查通过后清除软件密钥密文并标记销毁；保留不可恢复的元数据。 */
cis_status_t cis_key_repository_destroy_software_material(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
