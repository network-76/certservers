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

/* 插入密钥元数据；key_id 必须为新生成且从未使用的标识。 */
typedef cis_status_t (*cis_key_repository_insert_fn)(
    cis_db_txn_t *txn, const cis_key_record_t *record, cis_error_t *error);

cis_status_t cis_key_repository_insert(cis_db_txn_t *txn,
                                       const cis_key_record_t *record,
                                       cis_error_t *error);
/* 按 KEY-ID 查询元数据；绝不解密或返回明文私钥。 */
cis_status_t cis_key_repository_find(cis_db_txn_t *txn,
                                     cis_str_view_t key_id,
                                     cis_key_record_t *record,
                                     cis_error_t *error);
/* 原子更新密钥生命周期状态；调用方必须先执行授权与状态机校验。 */
cis_status_t cis_key_repository_update_state(cis_db_txn_t *txn,
                                              cis_str_view_t key_id,
                                              cis_str_view_t expected_state,
                                              cis_str_view_t new_state,
                                              cis_error_t *error);
/* 列出密钥的备份副本元数据；结果缓冲区由调用方提供。 */
cis_status_t cis_key_repository_list_backups(cis_db_txn_t *txn,
                                             cis_str_view_t key_id,
                                             void *out_items,
                                             size_t capacity,
                                             size_t *out_count,
                                             cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
