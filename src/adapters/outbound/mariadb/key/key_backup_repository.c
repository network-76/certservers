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
        !key_backup_repository_text(record->key_id, 36U) ||
        !key_backup_repository_text(record->storage_locator, 512U) ||
        record->wrapped_data_key.data == NULL || record->wrapped_data_key.len == 0U ||
        record->content_nonce.data == NULL || record->content_nonce.len != 12U ||
        record->content_tag.data == NULL || record->content_tag.len != 16U ||
        record->integrity_digest.data == NULL || record->integrity_digest.len != 32U ||
        !key_backup_repository_text(record->lifecycle_state, 24U)) {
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
        "destroyed_at=CASE WHEN ?='DESTROYED' THEN CURRENT_TIMESTAMP(6) ELSE destroyed_at END "
        "WHERE backup_id=? AND lifecycle_state=?";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !key_backup_repository_text(backup_id, 36U) ||
        !key_backup_repository_text(expected_state, 24U) ||
        !key_backup_repository_text(new_state, 24U)) {
        key_backup_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                    "key.backup.repository.state_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 0U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 1U, new_state, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 2U, backup_id, error);
    if (status == CIS_OK) status = key_backup_repository_bind_text(stmt, 3U, expected_state, error);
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
