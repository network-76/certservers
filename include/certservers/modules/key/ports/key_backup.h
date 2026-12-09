/* 中文接口说明：软件密钥加密备份的存储与 Repository 端口；备份文件只存密文。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_KEY_BACKUP_H
#define CERTSERVERS_MODULES_KEY_PORTS_KEY_BACKUP_H
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include "certservers/modules/key/ports/key_identifier.h"
#include "certservers/platform/database/db.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_str_view_t backup_id;
    cis_str_view_t key_id;
    cis_str_view_t storage_locator;
    cis_str_view_t wrapped_data_key;
    cis_str_view_t content_nonce;
    cis_str_view_t content_tag;
    cis_str_view_t integrity_digest;
    cis_str_view_t lifecycle_state;
} cis_key_backup_record_t;

typedef struct {
    cis_key_backup_record_t record;
    char backup_id[37];
    char key_id[37];
    char storage_locator[513];
    uint8_t wrapped_data_key[1024];
    uint8_t content_nonce[12];
    uint8_t content_tag[16];
    uint8_t integrity_digest[32];
    char lifecycle_state[25];
} cis_key_backup_record_buffer_t;

typedef struct {
    void *context;
    /* 将密文写入受控存储；locator 由存储层验证并绑定到指定命名空间。 */
    cis_status_t (*write)(void *context, cis_str_view_t locator,
                          cis_bytes_view_t ciphertext, cis_error_t *error);
    /* 读取备份密文到调用方缓冲区，输出长度由适配器设置。 */
    cis_status_t (*read)(void *context, cis_str_view_t locator,
                         cis_mut_bytes_t *ciphertext, cis_error_t *error);
    /* 幂等删除备份对象；对象不存在按删除成功处理。 */
    cis_status_t (*remove)(void *context, cis_str_view_t locator,
                           cis_error_t *error);
} cis_key_backup_storage_t;

typedef cis_status_t (*cis_key_backup_insert_fn)(
    cis_db_txn_t *txn, const cis_key_backup_record_t *record, cis_error_t *error);
cis_status_t cis_key_backup_repository_insert(cis_db_txn_t *txn,
                                               const cis_key_backup_record_t *record,
                                               cis_error_t *error);
/* 按备份 ID 查询副本元数据并复制到调用方缓冲区；不读取密文文件或解封 DEK。 */
cis_status_t cis_key_backup_repository_find(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_key_backup_record_buffer_t *out_record, cis_error_t *error);
typedef struct {
    cis_str_view_t backup_id;
    cis_str_view_t key_id;
    cis_str_view_t lifecycle_state;
    char backup_id_buffer[37];
    char key_id_buffer[37];
    char lifecycle_state_buffer[25];
} cis_key_backup_list_record_t;

/* 分页列出非敏感备份摘要；不读取文件定位符、封装 DEK 或认证材料。 */
cis_status_t cis_key_backup_repository_list_summary_by_key(
    cis_db_txn_t *txn, cis_str_view_t key_id, uint64_t offset,
    cis_key_backup_list_record_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error);
/* 分页列出完整备份副本元数据，供内部销毁和恢复影响检查使用。 */
cis_status_t cis_key_backup_repository_list_by_key(
    cis_db_txn_t *txn, cis_str_view_t key_id, uint64_t offset,
    cis_key_backup_record_buffer_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error);
typedef cis_status_t (*cis_key_backup_update_state_fn)(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error);

/* 准备对象内部视图指向自身缓冲区；创建后不得按值复制，使用完必须 clear。 */
typedef struct {
    cis_key_id_text_t backup_id;
    char key_id[37];
    uint8_t ciphertext[4096];
    size_t ciphertext_length;
    uint8_t wrapped_data_key[1024];
    uint8_t content_nonce[12];
    uint8_t content_tag[16];
    uint8_t integrity_digest[32];
    cis_key_backup_record_t record;
} cis_key_backup_prepared_t;

/* 只执行密码学准备，不访问数据库或外部存储；输出记录状态为 CREATING。 */
cis_status_t cis_key_backup_prepare(
    cis_crypto_engine_t *engine, cis_str_view_t key_id,
    cis_bytes_view_t backup_public_der, cis_bytes_view_t private_der,
    cis_key_backup_prepared_t *out_prepared, cis_error_t *error);
/* 在调用方数据库事务中登记 CREATING 元数据；调用方负责提交事务。 */
cis_status_t cis_key_backup_insert_prepared(
    cis_db_txn_t *txn, cis_key_backup_insert_fn insert_record,
    const cis_key_backup_prepared_t *prepared, cis_error_t *error);
/* 在数据库事务之外写入备份密文；必须在 CREATING 元数据提交后调用。 */
cis_status_t cis_key_backup_store_prepared(
    cis_key_backup_storage_t *storage,
    const cis_key_backup_prepared_t *prepared, cis_error_t *error);
/* 在数据库事务之外读取并校验存储密文及 SM3 摘要。 */
cis_status_t cis_key_backup_verify_storage(
    cis_crypto_engine_t *engine, cis_key_backup_storage_t *storage,
    const cis_key_backup_record_t *record, cis_error_t *error);
/* 在密文写入并验证成功后，于新事务中将副本从 CREATING 激活为 ACTIVE。 */
cis_status_t cis_key_backup_activate(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error);
/* 确认存储对象不存在后，将无法完成的 CREATING 副本标记 FAILED 并清除恢复材料。 */
cis_status_t cis_key_backup_mark_creation_failed(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error);
/* 清除准备阶段的密文和封装密钥暂存区。 */
void cis_key_backup_prepared_clear(cis_key_backup_prepared_t *prepared);

/* 验证备份摘要、SM2 解封 DEK 和 SM4-GCM 标签后恢复原私钥 DER。 */
cis_status_t cis_key_backup_restore(
    cis_crypto_engine_t *engine, cis_key_backup_storage_t *storage,
    const cis_key_backup_record_t *record,
    cis_bytes_view_t backup_private_der,
    cis_mut_bytes_t *private_der, cis_error_t *error);

/* 原子更新备份副本状态；比较期望状态，避免并发覆盖。 */
cis_status_t cis_key_backup_repository_update_state(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error);

/* 在独立事务中将有效副本冻结为销毁处理中；提交后再执行外部存储删除。 */
cis_status_t cis_key_backup_begin_destroy(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error);

/* 在数据库事务之外幂等删除外部密文对象；调用前必须已提交 DESTROYING 状态。 */
cis_status_t cis_key_backup_remove_storage(
    cis_key_backup_storage_t *storage, cis_str_view_t storage_locator,
    cis_error_t *error);
/* 删除成功后在新事务中将副本状态置为已销毁，并清除封装 DEK 元数据。 */
cis_status_t cis_key_backup_finish_destroy(
    cis_db_txn_t *txn, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
