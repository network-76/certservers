/* 中文接口说明：软件密钥备份应用服务；由用例拥有数据库事务并协调数据库与外部密文存储。 */
#ifndef CERTSERVERS_MODULES_KEY_APPLICATION_KEY_BACKUP_SERVICE_H
#define CERTSERVERS_MODULES_KEY_APPLICATION_KEY_BACKUP_SERVICE_H
#include <stddef.h>
#include <stdint.h>
#include "certservers/modules/key/ports/key_backup.h"
#include "certservers/modules/key/ports/key_repository.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef cis_status_t (*cis_key_backup_find_fn)(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_key_backup_record_buffer_t *out_record, cis_error_t *error);
/* 必须绑定 cis_key_repository_find_summary_for_update，实现行锁以串行化备份创建和销毁。 */
typedef cis_status_t (*cis_key_backup_key_find_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_list_record_t *out_record, cis_error_t *error);
typedef cis_status_t (*cis_key_backup_list_by_key_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id, uint64_t offset,
    cis_key_backup_record_buffer_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error);

/* 创建软件密钥备份；分阶段提交 CREATING、写入/验证密文，再提交 ACTIVE。 */
cis_status_t cis_key_backup_service_create_software(
    cis_db_t *database, cis_crypto_engine_t *engine,
    cis_key_backup_storage_t *storage, cis_bytes_view_t backup_public_der,
    cis_str_view_t key_id, cis_bytes_view_t private_der,
    cis_key_backup_key_find_fn find_key_record,
    cis_key_backup_insert_fn insert_record,
    cis_key_backup_update_state_fn update_state,
    cis_key_id_text_t *out_backup_id, cis_error_t *error);

/* 查询备份元数据并结束只读事务后，再读取文件、解封 DEK 和恢复私钥。 */
cis_status_t cis_key_backup_service_restore_software(
    cis_db_t *database, cis_crypto_engine_t *engine,
    cis_key_backup_storage_t *storage, cis_key_backup_find_fn find_record,
    cis_str_view_t backup_id, cis_bytes_view_t backup_private_der,
    cis_mut_bytes_t *out_private_der, cis_error_t *error);

/* 单副本销毁支持重试；先提交 DESTROYING，再删除外部对象，最后提交 DESTROYED。 */
cis_status_t cis_key_backup_service_destroy_copy(
    cis_db_t *database, cis_key_backup_storage_t *storage,
    cis_key_backup_find_fn find_record,
    cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error);

/* 销毁指定 KEY-ID 的全部可用备份副本；调用前必须先将密钥冻结为 DESTROYING。 */
cis_status_t cis_key_backup_service_destroy_all_for_key(
    cis_db_t *database, cis_key_backup_storage_t *storage,
    cis_key_backup_key_find_fn find_key_record,
    cis_key_backup_find_fn find_record,
    cis_key_backup_update_state_fn update_state,
    cis_key_backup_list_by_key_fn list_by_key,
    cis_str_view_t key_id, cis_error_t *error);


typedef cis_status_t (*cis_key_backup_key_precondition_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id, cis_error_t *error);
typedef cis_status_t (*cis_key_backup_key_state_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error);
typedef cis_status_t (*cis_key_backup_key_destroy_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_error_t *error);
typedef cis_status_t (*cis_key_backup_audit_fn)(
    void *context, cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t event, cis_error_t *error);

/* 完整销毁软件密钥：冻结密钥、销毁全部备份副本，再清除在线密钥密文。
 * 调用方必须先完成管理员二次验证和授权；审计回调在对应状态事务内写入审计事件。
 * 前置检查必须覆盖有效证书、活动任务及非备份形式的恢复材料。 */
cis_status_t cis_key_backup_service_destroy_key_software(
    cis_db_t *database, cis_key_backup_storage_t *storage,
    cis_key_backup_key_find_fn find_key_record,
    cis_key_backup_find_fn find_backup_record,
    cis_key_backup_update_state_fn update_backup_state,
    cis_key_backup_list_by_key_fn list_backups,
    cis_key_backup_key_precondition_fn check_preconditions,
    cis_key_backup_key_state_fn update_key_state,
    cis_key_backup_key_destroy_fn destroy_key_material,
    cis_key_backup_audit_fn record_audit, void *audit_context,
    cis_str_view_t key_id, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
