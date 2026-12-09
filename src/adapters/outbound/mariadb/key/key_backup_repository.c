/* 中文模块说明：MariaDB 备份副本元数据适配器；不保存备份密文内容或明文 DEK。 */
#include "certservers/modules/key/ports/key_backup.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

/* 设置稳定错误键，不输出备份材料和数据库绑定值。 */
static void key_backup_repository_error(cis_error_t *error, cis_status_t status,
                                        const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验文本元数据视图。 */
static int key_backup_repository_text(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 绑定文本值，语句层负责复制参数。 */
static cis_status_t key_backup_repository_bind_text(
    cis_db_stmt_t *stmt, size_t index, cis_str_view_t text, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = text;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 绑定二进制值，避免密文元数据被字符集转换。 */
static cis_status_t key_backup_repository_bind_bytes(
    cis_db_stmt_t *stmt, size_t index, cis_str_view_t bytes, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_BYTES;
    value.as.bytes = (cis_bytes_view_t){(const uint8_t *)bytes.data, bytes.len};
    return cis_db_stmt_bind(stmt, index, &value, error);
}


/* 仅允许备份副本状态机定义的单向转换。 */
static int key_backup_repository_transition_allowed(
    cis_str_view_t expected, cis_str_view_t next)
{
    if (expected.len == 8U && memcmp(expected.data, "CREATING", 8U) == 0)
        return (next.len == 6U && memcmp(next.data, "ACTIVE", 6U) == 0) ||
               (next.len == 6U && memcmp(next.data, "FAILED", 6U) == 0);
    if (expected.len == 6U && memcmp(expected.data, "ACTIVE", 6U) == 0)
        return next.len == 10U && memcmp(next.data, "DESTROYING", 10U) == 0;
    if (expected.len == 10U && memcmp(expected.data, "DESTROYING", 10U) == 0)
        return next.len == 9U && memcmp(next.data, "DESTROYED", 9U) == 0;
    return 0;
}

/* 插入备份副本元数据；对象存储只保存密文，数据库保存封装 DEK 和认证元数据。 */
cis_status_t cis_key_backup_repository_insert(
    cis_db_txn_t *txn, const cis_key_backup_record_t *record, cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_key_backup_copy "
        "(backup_id,key_id,protection_mode,storage_locator,wrapped_data_key,"
        "content_nonce,content_tag,integrity_digest,lifecycle_state) "
        "VALUES (?,?,'SOFTWARE',?,?,?,?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || record == NULL ||
        !key_backup_repository_text(record->backup_id, 36U) ||
        record->backup_id.len != 36U ||
        !key_backup_repository_text(record->key_id, 36U) ||
        record->key_id.len != 36U ||
        !key_backup_repository_text(record->storage_locator, 512U) ||
        record->storage_locator.len != 36U ||
        record->wrapped_data_key.data == NULL || record->wrapped_data_key.len == 0U ||
        record->content_nonce.data == NULL || record->content_nonce.len != 12U ||
        record->content_tag.data == NULL || record->content_tag.len != 16U ||
        record->integrity_digest.data == NULL || record->integrity_digest.len != 32U ||
        record->lifecycle_state.data == NULL ||
        record->lifecycle_state.len != 8U ||
        memcmp(record->lifecycle_state.data, "CREATING", 8U) != 0) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.insert_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 0U, record->backup_id, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 1U, record->key_id, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 2U, record->storage_locator, error);
    if (status == CIS_OK) status = key_backup_repository_bind_bytes(stmt, 3U, record->wrapped_data_key, error);
    if (status == CIS_OK) status = key_backup_repository_bind_bytes(stmt, 4U, record->content_nonce, error);
    if (status == CIS_OK) status = key_backup_repository_bind_bytes(stmt, 5U, record->content_tag, error);
    if (status == CIS_OK) status = key_backup_repository_bind_bytes(stmt, 6U, record->integrity_digest, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 7U, record->lifecycle_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_backup_repository_error(error, status, "key.backup.repository.insert_failed");
    return status;
}

/* 比较并交换备份副本状态；标记 DESTROYED 时同步记录销毁时间。 */
cis_status_t cis_key_backup_repository_update_state(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_key_backup_copy SET lifecycle_state=?,"
        "wrapped_data_key=CASE WHEN ? IN ('DESTROYED','FAILED') THEN NULL ELSE wrapped_data_key END,"
        "content_nonce=CASE WHEN ? IN ('DESTROYED','FAILED') THEN NULL ELSE content_nonce END,"
        "content_tag=CASE WHEN ? IN ('DESTROYED','FAILED') THEN NULL ELSE content_tag END,"
        "destroyed_at=CASE WHEN ?='DESTROYED' THEN CURRENT_TIMESTAMP(6) ELSE destroyed_at END "
        "WHERE backup_id=? AND lifecycle_state=?";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !key_backup_repository_text(backup_id, 36U) ||
        backup_id.len != 36U ||
        !key_backup_repository_text(expected_state, 24U) ||
        !key_backup_repository_text(new_state, 24U) ||
        !key_backup_repository_transition_allowed(expected_state, new_state)) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.state_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 0U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 1U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 2U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 3U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 4U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 5U, backup_id, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 6U, expected_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        key_backup_repository_error(error, CIS_ERR_CONFLICT,
                                    "key.backup.repository.state_conflict");
        return CIS_ERR_CONFLICT;
    }
    return status;
}


/* 将数据库文本列复制到固定缓冲区；可空列以 NULL 视图返回。 */
static cis_status_t key_backup_repository_read_text(
    cis_db_stmt_t *stmt, size_t index, char *buffer, size_t capacity,
    cis_str_view_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type != CIS_DB_VALUE_TEXT || value.as.text.data == NULL ||
        value.as.text.len == 0U || value.as.text.len >= capacity ||
        memchr(value.as.text.data, '\0', value.as.text.len) != NULL) {
        key_backup_repository_error(error, CIS_ERR_INTEGRITY,
                                    "key.backup.repository.invalid_text");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.text.data, value.as.text.len);
    buffer[value.as.text.len] = '\0';
    *out = (cis_str_view_t){buffer, value.as.text.len};
    return CIS_OK;
}

/* 将数据库二进制列复制到固定缓冲区。 */
static cis_status_t key_backup_repository_read_bytes(
    cis_db_stmt_t *stmt, size_t index, uint8_t *buffer, size_t capacity,
    cis_str_view_t *out, int nullable, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_NULL && nullable) {
        *out = (cis_str_view_t){NULL, 0U};
        return CIS_OK;
    }
    if (value.type != CIS_DB_VALUE_BYTES || value.as.bytes.data == NULL ||
        value.as.bytes.len == 0U || value.as.bytes.len > capacity) {
        key_backup_repository_error(error, CIS_ERR_INTEGRITY,
                                    "key.backup.repository.invalid_binary");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.bytes.data, value.as.bytes.len);
    *out = (cis_str_view_t){(const char *)buffer, value.as.bytes.len};
    return CIS_OK;
}

/* 按备份 ID 查询副本元数据；密文文件仍由独立存储端口读取。 */
cis_status_t cis_key_backup_repository_find(
    cis_db_txn_t *txn, cis_str_view_t backup_id,
    cis_key_backup_record_buffer_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT backup_id,key_id,storage_locator,wrapped_data_key,content_nonce,"
        "content_tag,integrity_digest,lifecycle_state "
        "FROM cis_key_backup_copy WHERE backup_id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || out_record == NULL ||
        !key_backup_repository_text(backup_id, 36U) || backup_id.len != 36U) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.find_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_text(stmt, 0U, backup_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        key_backup_repository_error(error, CIS_ERR_NOT_FOUND,
                                    "key.backup.repository.not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = key_backup_repository_read_text(stmt, 0U, out_record->backup_id,
            sizeof(out_record->backup_id), &out_record->record.backup_id, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_text(stmt, 1U, out_record->key_id,
            sizeof(out_record->key_id), &out_record->record.key_id, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_text(stmt, 2U, out_record->storage_locator,
            sizeof(out_record->storage_locator), &out_record->record.storage_locator, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_bytes(stmt, 3U, out_record->wrapped_data_key,
            sizeof(out_record->wrapped_data_key), &out_record->record.wrapped_data_key, 1, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_bytes(stmt, 4U, out_record->content_nonce,
            sizeof(out_record->content_nonce), &out_record->record.content_nonce, 1, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_bytes(stmt, 5U, out_record->content_tag,
            sizeof(out_record->content_tag), &out_record->record.content_tag, 1, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_bytes(stmt, 6U, out_record->integrity_digest,
            sizeof(out_record->integrity_digest), &out_record->record.integrity_digest, 0, error);
    if (status == CIS_OK)
        status = key_backup_repository_read_text(stmt, 7U, out_record->lifecycle_state,
            sizeof(out_record->lifecycle_state), &out_record->record.lifecycle_state, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) {
        memset(out_record, 0, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            key_backup_repository_error(error, status,
                                         "key.backup.repository.find_failed");
    }
    return status;
}


/* 绑定分页使用的无符号整数参数。 */
static cis_status_t key_backup_repository_bind_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t number, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 分页读取备份副本非敏感摘要；查询不选择文件定位符和封装恢复材料。 */
cis_status_t cis_key_backup_repository_list_summary_by_key(
    cis_db_txn_t *txn, cis_str_view_t key_id, uint64_t offset,
    cis_key_backup_list_record_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error)
{
    static const char sql[] =
        "SELECT backup_id,key_id,lifecycle_state "
        "FROM cis_key_backup_copy WHERE key_id=? "
        "ORDER BY created_at DESC,backup_id ASC LIMIT ? OFFSET ?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    size_t count = 0U, i;
    if (out_count != NULL) *out_count = 0U;
    if (records != NULL && capacity <= 100U)
        for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
    if (txn == NULL || records == NULL || capacity == 0U ||
        capacity > 100U || out_count == NULL ||
        !key_backup_repository_text(key_id, 36U) || key_id.len != 36U) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.summary_list_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_u64(stmt, 1U, (uint64_t)capacity, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_u64(stmt, 2U, offset, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    while (status == CIS_OK && count < capacity) {
        status = cis_db_stmt_fetch(stmt, &fetched, error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        status = key_backup_repository_read_text(stmt, 0U,
            records[count].backup_id_buffer, sizeof(records[count].backup_id_buffer),
            &records[count].backup_id, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_text(stmt, 1U,
                records[count].key_id_buffer, sizeof(records[count].key_id_buffer),
                &records[count].key_id, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_text(stmt, 2U,
                records[count].lifecycle_state_buffer,
                sizeof(records[count].lifecycle_state_buffer),
                &records[count].lifecycle_state, error);
        if (status == CIS_OK) ++count;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK) {
        *out_count = count;
        key_backup_repository_error(error, CIS_OK, "ok");
    } else {
        for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
        if (error != NULL && error->code == CIS_OK)
            key_backup_repository_error(error, status,
                                         "key.backup.repository.summary_list_failed");
    }
    return status;
}

/* 分页列出同一密钥的备份副本，最多读取调用方缓冲区容量条记录。 */
cis_status_t cis_key_backup_repository_list_by_key(
    cis_db_txn_t *txn, cis_str_view_t key_id, uint64_t offset,
    cis_key_backup_record_buffer_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error)
{
    static const char sql[] =
        "SELECT backup_id,key_id,storage_locator,wrapped_data_key,content_nonce,"
        "content_tag,integrity_digest,lifecycle_state "
        "FROM cis_key_backup_copy WHERE key_id=? "
        "ORDER BY created_at DESC,backup_id ASC LIMIT ? OFFSET ?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    size_t count = 0U;
    size_t i;
    if (out_count != NULL) *out_count = 0U;
    if (records != NULL && capacity <= 100U)
        for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
    if (txn == NULL || records == NULL || capacity == 0U ||
        capacity > 100U || out_count == NULL ||
        !key_backup_repository_text(key_id, 36U) || key_id.len != 36U) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.list_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_u64(stmt, 1U, (uint64_t)capacity, error);
    if (status == CIS_OK)
        status = key_backup_repository_bind_u64(stmt, 2U, offset, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    while (status == CIS_OK && count < capacity) {
        status = cis_db_stmt_fetch(stmt, &fetched, error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        status = key_backup_repository_read_text(stmt, 0U, records[count].backup_id,
            sizeof(records[count].backup_id), &records[count].record.backup_id, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_text(stmt, 1U, records[count].key_id,
                sizeof(records[count].key_id), &records[count].record.key_id, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_text(stmt, 2U, records[count].storage_locator,
                sizeof(records[count].storage_locator), &records[count].record.storage_locator, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_bytes(stmt, 3U, records[count].wrapped_data_key,
                sizeof(records[count].wrapped_data_key), &records[count].record.wrapped_data_key, 1, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_bytes(stmt, 4U, records[count].content_nonce,
                sizeof(records[count].content_nonce), &records[count].record.content_nonce, 1, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_bytes(stmt, 5U, records[count].content_tag,
                sizeof(records[count].content_tag), &records[count].record.content_tag, 1, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_bytes(stmt, 6U, records[count].integrity_digest,
                sizeof(records[count].integrity_digest), &records[count].record.integrity_digest, 0, error);
        if (status == CIS_OK)
            status = key_backup_repository_read_text(stmt, 7U, records[count].lifecycle_state,
                sizeof(records[count].lifecycle_state), &records[count].record.lifecycle_state, error);
        if (status == CIS_OK) ++count;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK) {
        *out_count = count;
        key_backup_repository_error(error, CIS_OK, "ok");
    } else {
        for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
        if (error != NULL && error->code == CIS_OK)
            key_backup_repository_error(error, status,
                                         "key.backup.repository.list_failed");
    }
    return status;
}
