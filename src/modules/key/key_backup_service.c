/* 中文模块说明：协调备份元数据事务与文件存储副作用，避免数据库事务跨越文件 I/O。 */
#include "certservers/modules/key/application/key_backup_service.h"
#include <stdio.h>
#include <string.h>

/* 使用 volatile 清理备份记录缓冲区中的封装 DEK 和内部视图。 */
static void key_backup_service_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不包含备份密钥材料的稳定错误信息。 */
static void key_backup_service_error(cis_error_t *error, cis_status_t status,
                                     const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 开启 READ COMMITTED 事务；只读事务与写事务均由本应用服务拥有。 */
static cis_status_t key_backup_service_begin(
    cis_db_t *database, int read_only, cis_db_txn_t **out_txn,
    cis_error_t *error)
{
    cis_db_txn_options_t options = {
        read_only ? 1U : 0U, CIS_DB_ISOLATION_READ_COMMITTED
    };
    if (out_txn != NULL) *out_txn = NULL;
    if (database == NULL || out_txn == NULL) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.database_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return cis_db_txn_begin(database, &options, out_txn, error);
}

/* 提交事务并销毁事务句柄；提交失败一律按结果未知处理。 */
static cis_status_t key_backup_service_commit(
    cis_db_txn_t *txn, cis_error_t *error)
{
    cis_status_t status;
    if (txn == NULL) return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_txn_commit(txn, error);
    cis_db_txn_destroy(txn);
    if (status != CIS_OK) {
        key_backup_service_error(error, CIS_ERR_OUTCOME_UNKNOWN,
                                 "key.backup.service.commit_outcome_unknown");
        return CIS_ERR_OUTCOME_UNKNOWN;
    }
    return CIS_OK;
}

/* 回滚并销毁未提交事务；回滚错误不覆盖原始业务错误。 */
static void key_backup_service_rollback(cis_db_txn_t *txn, cis_error_t *error)
{
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, error);
        cis_db_txn_destroy(txn);
    }
}

/* 在新事务中将确认无外部对象的 CREATING 记录置为 FAILED。 */
static cis_status_t key_backup_service_mark_failed(
    cis_db_t *database, cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id)
{
    cis_db_txn_t *txn = NULL;
    cis_error_t local_error = {0};
    cis_status_t status = key_backup_service_begin(database, 0, &txn, &local_error);
    if (status == CIS_OK)
        status = cis_key_backup_mark_creation_failed(
            txn, update_state, backup_id, &local_error);
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, &local_error);
        return status;
    }
    return key_backup_service_commit(txn, &local_error);
}

/* 创建软件密钥备份；所有密码操作和外部文件访问均在数据库事务之外执行。 */
cis_status_t cis_key_backup_service_create_software(
    cis_db_t *database, cis_crypto_engine_t *engine,
    cis_key_backup_storage_t *storage, cis_bytes_view_t backup_public_der,
    cis_str_view_t key_id, cis_bytes_view_t private_der,
    cis_key_backup_key_find_fn find_key_record,
    cis_key_backup_insert_fn insert_record,
    cis_key_backup_update_state_fn update_state,
    cis_key_id_text_t *out_backup_id, cis_error_t *error)
{
    cis_key_backup_prepared_t prepared;
    cis_key_list_record_t key_record;
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    int storage_may_exist = 0;
    if (out_backup_id != NULL) memset(out_backup_id, 0, sizeof(*out_backup_id));
    memset(&prepared, 0, sizeof(prepared));
    memset(&key_record, 0, sizeof(key_record));
    if (database == NULL || engine == NULL || storage == NULL ||
        find_key_record == NULL ||
        storage->write == NULL || storage->read == NULL || storage->remove == NULL ||
        insert_record == NULL || update_state == NULL || out_backup_id == NULL) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.create_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_key_backup_prepare(engine, key_id, backup_public_der,
                                    private_der, &prepared, error);
    if (status != CIS_OK) return status;
    *out_backup_id = prepared.backup_id;

    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = find_key_record(txn, key_id, &key_record, error);
    if (status == CIS_OK &&
        (key_record.key_id.data == NULL || key_record.key_id.len != key_id.len ||
         memcmp(key_record.key_id.data, key_id.data, key_id.len) != 0 ||
         key_record.lifecycle_state.data == NULL ||
         key_record.lifecycle_state.len != 6U ||
         memcmp(key_record.lifecycle_state.data, "ACTIVE", 6U) != 0 ||
         key_record.storage_kind.data == NULL ||
         key_record.storage_kind.len != 8U ||
         memcmp(key_record.storage_kind.data, "SOFTWARE", 8U) != 0)) {
        status = CIS_ERR_INVALID_STATE;
        key_backup_service_error(error, status, "key.backup.service.key_not_active_software");
    }
    if (status == CIS_OK)
        status = cis_key_backup_insert_prepared(txn, insert_record, &prepared, error);
    key_backup_service_wipe(&key_record, sizeof(key_record));
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        cis_key_backup_prepared_clear(&prepared);
        return status;
    }
    status = key_backup_service_commit(txn, error);
    txn = NULL;
    if (status != CIS_OK) {
        cis_key_backup_prepared_clear(&prepared);
        return status;
    }

    storage_may_exist = 1;
    status = cis_key_backup_store_prepared(storage, &prepared, error);
    if (status == CIS_OK)
        status = cis_key_backup_verify_storage(engine, storage, &prepared.record, error);
    if (status != CIS_OK) {
        cis_status_t original_status = status;
        cis_error_t original_error;
        if (error != NULL) original_error = *error;
        if (storage_may_exist &&
            cis_key_backup_remove_storage(storage, prepared.record.storage_locator,
                                          error) != CIS_OK) {
            cis_key_backup_prepared_clear(&prepared);
            key_backup_service_error(error, CIS_ERR_OUTCOME_UNKNOWN,
                                     "key.backup.service.creation_cleanup_pending");
            return CIS_ERR_OUTCOME_UNKNOWN;
        }
        if (key_backup_service_mark_failed(database, update_state,
            (cis_str_view_t){prepared.backup_id.value, 36U}) != CIS_OK) {
            cis_key_backup_prepared_clear(&prepared);
            key_backup_service_error(error, CIS_ERR_OUTCOME_UNKNOWN,
                                     "key.backup.service.failed_state_pending");
            return CIS_ERR_OUTCOME_UNKNOWN;
        }
        cis_key_backup_prepared_clear(&prepared);
        if (error != NULL) *error = original_error;
        return original_status;
    }

    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = cis_key_backup_activate(
            txn, update_state, (cis_str_view_t){prepared.backup_id.value, 36U}, error);
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        cis_key_backup_prepared_clear(&prepared);
        return status;
    }
    status = key_backup_service_commit(txn, error);
    cis_key_backup_prepared_clear(&prepared);
    return status;
}

/* 读取元数据并提交只读事务后，再执行文件读取、摘要校验和私钥恢复。 */
cis_status_t cis_key_backup_service_restore_software(
    cis_db_t *database, cis_crypto_engine_t *engine,
    cis_key_backup_storage_t *storage, cis_key_backup_find_fn find_record,
    cis_str_view_t backup_id, cis_bytes_view_t backup_private_der,
    cis_mut_bytes_t *out_private_der, cis_error_t *error)
{
    cis_key_backup_record_buffer_t record;
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    memset(&record, 0, sizeof(record));
    if (out_private_der != NULL) out_private_der->len = 0U;
    if (database == NULL || engine == NULL || storage == NULL ||
        find_record == NULL || backup_id.data == NULL || backup_id.len != 36U ||
        backup_private_der.data == NULL || backup_private_der.len == 0U ||
        out_private_der == NULL || out_private_der->data == NULL) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.restore_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_backup_service_begin(database, 1, &txn, error);
    if (status == CIS_OK)
        status = find_record(txn, backup_id, &record, error);
    if (status == CIS_OK &&
        (record.record.lifecycle_state.data == NULL ||
         record.record.lifecycle_state.len != 6U ||
         memcmp(record.record.lifecycle_state.data, "ACTIVE", 6U) != 0)) {
        status = CIS_ERR_INVALID_STATE;
        key_backup_service_error(error, status, "key.backup.service.restore_copy_not_active");
    }
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        key_backup_service_wipe(&record, sizeof(record));
        return status;
    }
    status = key_backup_service_commit(txn, error);
    if (status == CIS_OK)
        status = cis_key_backup_restore(engine, storage, &record.record,
                                        backup_private_der, out_private_der, error);
    key_backup_service_wipe(&record, sizeof(record));
    if (status != CIS_OK) {
        key_backup_service_wipe(out_private_der->data, out_private_der->capacity);
        out_private_der->len = 0U;
    }
    return status;
}

/* 幂等销毁单个备份副本；数据库状态提交与文件删除分属不同事务阶段。 */
cis_status_t cis_key_backup_service_destroy_copy(
    cis_db_t *database, cis_key_backup_storage_t *storage,
    cis_key_backup_find_fn find_record,
    cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id, cis_error_t *error)
{
    cis_key_backup_record_buffer_t record;
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    int already_destroyed = 0;
    memset(&record, 0, sizeof(record));
    if (database == NULL || storage == NULL || storage->remove == NULL ||
        find_record == NULL || update_state == NULL ||
        backup_id.data == NULL || backup_id.len != 36U) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.destroy_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK) status = find_record(txn, backup_id, &record, error);
    if (status == CIS_OK) {
        cis_str_view_t state = record.record.lifecycle_state;
        if (state.data != NULL && state.len == 6U &&
            memcmp(state.data, "ACTIVE", 6U) == 0) {
            status = cis_key_backup_begin_destroy(txn, update_state, backup_id, error);
        } else if (state.data != NULL && state.len == 10U &&
                   memcmp(state.data, "DESTROYING", 10U) == 0) {
            status = CIS_OK;
        } else if (state.data != NULL && state.len == 9U &&
                   memcmp(state.data, "DESTROYED", 9U) == 0) {
            already_destroyed = 1;
        } else {
            status = CIS_ERR_INVALID_STATE;
            key_backup_service_error(error, status, "key.backup.service.state_invalid");
        }
    }
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        key_backup_service_wipe(&record, sizeof(record));
        return status;
    }
    status = key_backup_service_commit(txn, error);
    txn = NULL;
    if (status != CIS_OK) {
        key_backup_service_wipe(&record, sizeof(record));
        return status;
    }
    if (already_destroyed) {
        key_backup_service_wipe(&record, sizeof(record));
        return CIS_OK;
    }
    if (record.record.storage_locator.data == NULL ||
        record.record.storage_locator.len == 0U) {
        key_backup_service_wipe(&record, sizeof(record));
        key_backup_service_error(error, CIS_ERR_INTEGRITY,
                                 "key.backup.service.destroy_locator_missing");
        return CIS_ERR_INTEGRITY;
    }
    status = cis_key_backup_remove_storage(storage, record.record.storage_locator, error);
    key_backup_service_wipe(&record, sizeof(record));
    if (status != CIS_OK) return status;

    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = cis_key_backup_finish_destroy(txn, update_state, backup_id, error);
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        return status;
    }
    return key_backup_service_commit(txn, error);
}


/* 在密钥已冻结为 DESTROYING 后，逐副本销毁全部 ACTIVE/DESTROYING 备份。 */
cis_status_t cis_key_backup_service_destroy_all_for_key(
    cis_db_t *database, cis_key_backup_storage_t *storage,
    cis_key_backup_key_find_fn find_key_record,
    cis_key_backup_find_fn find_record,
    cis_key_backup_update_state_fn update_state,
    cis_key_backup_list_by_key_fn list_by_key,
    cis_str_view_t key_id, cis_error_t *error)
{
    uint64_t offset = 0U;
    cis_status_t status = CIS_OK;
    if (database == NULL || storage == NULL || find_key_record == NULL ||
        find_record == NULL || update_state == NULL || list_by_key == NULL ||
        key_id.data == NULL || key_id.len != 36U) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.destroy_all_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (;;) {
        cis_key_backup_record_buffer_t records[50];
        cis_key_list_record_t key_record;
        char backup_ids[50][37];
        char states[50][25];
        size_t count = 0U, i;
        cis_db_txn_t *txn = NULL;
        cis_error_t local_error = {0};
        memset(records, 0, sizeof(records));
        memset(&key_record, 0, sizeof(key_record));
        memset(backup_ids, 0, sizeof(backup_ids));
        memset(states, 0, sizeof(states));
        status = key_backup_service_begin(database, 1, &txn, &local_error);
        if (status == CIS_OK)
            status = find_key_record(txn, key_id, &key_record, &local_error);
        if (status == CIS_OK &&
            (key_record.lifecycle_state.data == NULL ||
             key_record.lifecycle_state.len != 10U ||
             memcmp(key_record.lifecycle_state.data, "DESTROYING", 10U) != 0)) {
            status = CIS_ERR_INVALID_STATE;
            key_backup_service_error(&local_error, status,
                                     "key.backup.service.key_not_frozen");
        }
        if (status == CIS_OK)
            status = list_by_key(txn, key_id, offset, records, 50U, &count, &local_error);
        key_backup_service_wipe(&key_record, sizeof(key_record));
        if (status != CIS_OK) {
            key_backup_service_rollback(txn, &local_error);
            key_backup_service_wipe(records, sizeof(records));
            key_backup_service_error(error, status, "key.backup.service.destroy_all_list_failed");
            return status;
        }
        status = key_backup_service_commit(txn, &local_error);
        if (status != CIS_OK) {
            key_backup_service_wipe(records, sizeof(records));
            key_backup_service_error(error, status, "key.backup.service.destroy_all_list_commit_unknown");
            return status;
        }
        for (i = 0U; i < count; ++i) {
            cis_str_view_t backup_id = records[i].record.backup_id;
            cis_str_view_t state = records[i].record.lifecycle_state;
            if (backup_id.data == NULL || backup_id.len != 36U ||
                state.data == NULL || state.len == 0U || state.len >= sizeof(states[i])) {
                key_backup_service_wipe(records, sizeof(records));
                key_backup_service_error(error, CIS_ERR_INTEGRITY,
                                         "key.backup.service.destroy_all_record_invalid");
                return CIS_ERR_INTEGRITY;
            }
            memcpy(backup_ids[i], backup_id.data, backup_id.len);
            memcpy(states[i], state.data, state.len);
        }
        key_backup_service_wipe(records, sizeof(records));
        for (i = 0U; i < count; ++i) {
            cis_str_view_t backup_id = {backup_ids[i], 36U};
            if (strcmp(states[i], "ACTIVE") == 0 ||
                strcmp(states[i], "DESTROYING") == 0) {
                status = cis_key_backup_service_destroy_copy(
                    database, storage, find_record, update_state, backup_id, error);
                if (status != CIS_OK) {
                    key_backup_service_wipe(backup_ids, sizeof(backup_ids));
                    key_backup_service_wipe(states, sizeof(states));
                    return status;
                }
            } else if (strcmp(states[i], "DESTROYED") != 0 &&
                       strcmp(states[i], "FAILED") != 0) {
                key_backup_service_wipe(backup_ids, sizeof(backup_ids));
                key_backup_service_wipe(states, sizeof(states));
                key_backup_service_error(error, CIS_ERR_INVALID_STATE,
                                         "key.backup.service.destroy_all_pending_copy");
                return CIS_ERR_INVALID_STATE;
            }
        }
        key_backup_service_wipe(backup_ids, sizeof(backup_ids));
        key_backup_service_wipe(states, sizeof(states));
        if (count < 50U) break;
        if (offset > UINT64_MAX - (uint64_t)count) {
            key_backup_service_error(error, CIS_ERR_RESOURCE_EXHAUSTED,
                                     "key.backup.service.destroy_all_offset_overflow");
            return CIS_ERR_RESOURCE_EXHAUSTED;
        }
        offset += (uint64_t)count;
    }
    return CIS_OK;
}


/* 完整销毁软件密钥：先冻结并审计，再删除所有备份对象，最后清除在线密钥密文。 */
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
    cis_str_view_t key_id, cis_error_t *error)
{
    cis_key_list_record_t key_record;
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    cis_str_view_t event;
    memset(&key_record, 0, sizeof(key_record));
    if (database == NULL || storage == NULL || find_key_record == NULL ||
        find_backup_record == NULL || update_backup_state == NULL ||
        list_backups == NULL || check_preconditions == NULL ||
        update_key_state == NULL || destroy_key_material == NULL ||
        record_audit == NULL || key_id.data == NULL || key_id.len != 36U) {
        key_backup_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                                 "key.backup.service.destroy_key_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    /* 锁定密钥行，验证状态并在同一事务内执行前置检查、冻结和审计。 */
    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = find_key_record(txn, key_id, &key_record, error);
    if (status == CIS_OK &&
        (key_record.key_id.data == NULL || key_record.key_id.len != key_id.len ||
         memcmp(key_record.key_id.data, key_id.data, key_id.len) != 0 ||
         key_record.storage_kind.data == NULL ||
         key_record.storage_kind.len != 8U ||
         memcmp(key_record.storage_kind.data, "SOFTWARE", 8U) != 0)) {
        status = CIS_ERR_UNSUPPORTED;
        key_backup_service_error(error, status,
                                 "key.backup.service.destroy_key_not_software");
    }
    if (status == CIS_OK &&
        key_record.lifecycle_state.data != NULL &&
        key_record.lifecycle_state.len == 6U &&
        memcmp(key_record.lifecycle_state.data, "ACTIVE", 6U) == 0) {
        status = check_preconditions(txn, key_id, error);
        if (status == CIS_OK)
            status = update_key_state(txn, key_id,
                (cis_str_view_t){"ACTIVE", 6U},
                (cis_str_view_t){"DESTROYING", 10U}, error);
        event = (cis_str_view_t){"key.destroy.started", 19U};
    } else if (status == CIS_OK &&
        key_record.lifecycle_state.data != NULL &&
        key_record.lifecycle_state.len == 10U &&
        memcmp(key_record.lifecycle_state.data, "DESTROYING", 10U) == 0) {
        event = (cis_str_view_t){"key.destroy.resumed", 19U};
    } else if (status == CIS_OK) {
        status = CIS_ERR_INVALID_STATE;
        key_backup_service_error(error, status,
                                 "key.backup.service.destroy_key_state_invalid");
        event = (cis_str_view_t){NULL, 0U};
    } else {
        event = (cis_str_view_t){NULL, 0U};
    }
    key_backup_service_wipe(&key_record, sizeof(key_record));
    if (status == CIS_OK)
        status = record_audit(audit_context, txn, key_id, event, error);
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        return status;
    }
    status = key_backup_service_commit(txn, error);
    txn = NULL;
    if (status != CIS_OK) return status;

    /* 密钥保持 DESTROYING；备份协调器逐副本删除并对中间状态支持重试。 */
    status = cis_key_backup_service_destroy_all_for_key(
        database, storage, find_key_record, find_backup_record,
        update_backup_state, list_backups, key_id, error);
    if (status != CIS_OK) return status;

    /* 所有备份均已处置后，才清除数据库中的在线密钥密文和保护元数据。 */
    memset(&key_record, 0, sizeof(key_record));
    status = key_backup_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = find_key_record(txn, key_id, &key_record, error);
    if (status == CIS_OK &&
        (key_record.lifecycle_state.data == NULL ||
         key_record.lifecycle_state.len != 10U ||
         memcmp(key_record.lifecycle_state.data, "DESTROYING", 10U) != 0 ||
         key_record.storage_kind.data == NULL ||
         key_record.storage_kind.len != 8U ||
         memcmp(key_record.storage_kind.data, "SOFTWARE", 8U) != 0)) {
        status = CIS_ERR_INVALID_STATE;
        key_backup_service_error(error, status,
                                 "key.backup.service.destroy_key_not_frozen");
    }
    key_backup_service_wipe(&key_record, sizeof(key_record));
    if (status == CIS_OK)
        status = destroy_key_material(txn, key_id,
            (cis_str_view_t){"DESTROYING", 10U}, error);
    if (status == CIS_OK)
        status = record_audit(audit_context, txn, key_id,
            (cis_str_view_t){"key.destroy.completed", 21U}, error);
    if (status != CIS_OK) {
        key_backup_service_rollback(txn, error);
        return status;
    }
    return key_backup_service_commit(txn, error);
}
