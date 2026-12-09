/* 中文模块说明：MariaDB 密钥元数据持久化适配器；只保存加密私钥材料或硬件引用。 */
#include "certservers/modules/key/ports/key_repository.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

/* 设置稳定错误键，不暴露 SQL、绑定值或密钥材料。 */
static void key_repository_error(cis_error_t *error, cis_status_t status,
                                 const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验元数据文本视图，拒绝空值、超长值和内嵌 NUL。 */
static int key_repository_text_valid(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 绑定文本参数；语句层会复制输入数据。 */
static cis_status_t key_repository_bind_text(cis_db_stmt_t *stmt, size_t index,
                                             cis_str_view_t text, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_TEXT;
    value.as.text = text;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 绑定二进制参数；不将私钥密文误当作文本处理。 */
static cis_status_t key_repository_bind_bytes(cis_db_stmt_t *stmt, size_t index,
                                              cis_str_view_t bytes, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_BYTES;
    value.as.bytes = (cis_bytes_view_t){(const uint8_t *)bytes.data, bytes.len};
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 绑定 SQL NULL，用于软件/硬件模式互斥的存储字段。 */
static cis_status_t key_repository_bind_null(cis_db_stmt_t *stmt, size_t index,
                                             cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_NULL;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 仅允许密钥生命周期中明确设计的可逆冻结转换。 */
static int key_repository_transition_allowed(
    cis_str_view_t expected, cis_str_view_t next)
{
    return (expected.len == 6U && memcmp(expected.data, "ACTIVE", 6U) == 0 &&
            next.len == 10U && memcmp(next.data, "DESTROYING", 10U) == 0) ||
           (expected.len == 10U && memcmp(expected.data, "DESTROYING", 10U) == 0 &&
            next.len == 6U && memcmp(next.data, "ACTIVE", 6U) == 0);
}

/* 插入唯一密钥元数据；私钥字段只接受已加密材料，硬件模式只接受设备引用。 */
cis_status_t cis_key_repository_insert(cis_db_txn_t *txn,
                                       const cis_key_record_t *record,
                                       cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_key_object (key_id,algorithm,algorithm_parameters,key_usage,"
        "protection_mode,storage_kind,encrypted_private_material,private_material_nonce,"
        "private_material_tag,protection_key_id,hardware_key_ref,public_material,"
        "lifecycle_state,owner_object_type,owner_object_id) "
        "VALUES (?,?,NULL,?,?,?,?,?,?,?,?,?,?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    int software;
    int hardware;
    if (txn == NULL || record == NULL ||
        !key_repository_text_valid(record->key_id, 36U) || record->key_id.len != 36U ||
        !key_repository_text_valid(record->algorithm, 32U) ||
        record->algorithm.len != 3U || memcmp(record->algorithm.data, "SM2", 3U) != 0 ||
        !key_repository_text_valid(record->key_usage, 32U) ||
        !((record->key_usage.len == 4U && memcmp(record->key_usage.data, "SIGN", 4U) == 0) ||
          (record->key_usage.len == 7U && memcmp(record->key_usage.data, "ENCRYPT", 7U) == 0)) ||
        !key_repository_text_valid(record->protection_mode, 16U) ||
        !key_repository_text_valid(record->storage_kind, 16U) ||
        !key_repository_text_valid(record->lifecycle_state, 24U) ||
        record->lifecycle_state.len != 6U ||
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) != 0 ||
        !key_repository_text_valid(record->owner_object_type, 48U) ||
        !key_repository_text_valid(record->owner_object_id, 128U) ||
        record->public_material.data == NULL || record->public_material.len == 0U ||
        record->public_material.len > 1024U) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT, "key.repository.insert.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    software = record->storage_kind.len == 8U &&
               memcmp(record->storage_kind.data, "SOFTWARE", 8U) == 0;
    hardware = record->storage_kind.len == 8U &&
               memcmp(record->storage_kind.data, "HARDWARE", 8U) == 0;
    if ((!software && !hardware) ||
        (software && (record->protection_mode.len != 8U ||
          memcmp(record->protection_mode.data, "SOFTWARE", 8U) != 0)) ||
        (hardware && (record->protection_mode.len != 8U ||
          memcmp(record->protection_mode.data, "HARDWARE", 8U) != 0)) ||
        (software && (!key_repository_text_valid(record->protection_key_id, 36U) ||
          record->protection_key_id.len != 36U ||
          record->encrypted_private_material.data == NULL ||
          record->encrypted_private_material.len == 0U ||
          record->private_material_nonce.data == NULL ||
          record->private_material_nonce.len != 12U ||
          record->private_material_tag.data == NULL ||
          record->private_material_tag.len != 16U ||
          record->hardware_key_ref.len != 0U)) ||
        (hardware && (record->hardware_key_ref.data == NULL ||
          record->hardware_key_ref.len == 0U || record->hardware_key_ref.len > 512U ||
          record->encrypted_private_material.len != 0U ||
          record->private_material_nonce.len != 0U ||
          record->private_material_tag.len != 0U))) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT, "key.repository.storage_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    key_repository_error(error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 0U, record->key_id, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 1U, record->algorithm, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 2U, record->key_usage, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 3U, record->protection_mode, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 4U, record->storage_kind, error);
    if (status == CIS_OK) {
        if (software) status = key_repository_bind_bytes(stmt, 5U, record->encrypted_private_material, error);
        else status = key_repository_bind_null(stmt, 5U, error);
    }
    if (status == CIS_OK) {
        if (software) status = key_repository_bind_bytes(stmt, 6U, record->private_material_nonce, error);
        else status = key_repository_bind_null(stmt, 6U, error);
    }
    if (status == CIS_OK) {
        if (software) status = key_repository_bind_bytes(stmt, 7U, record->private_material_tag, error);
        else status = key_repository_bind_null(stmt, 7U, error);
    }
    if (status == CIS_OK) {
        if (software) status = key_repository_bind_text(stmt, 8U, record->protection_key_id, error);
        else status = key_repository_bind_null(stmt, 8U, error);
    }
    if (status == CIS_OK) {
        if (hardware) status = key_repository_bind_bytes(stmt, 9U, record->hardware_key_ref, error);
        else status = key_repository_bind_null(stmt, 9U, error);
    }
    if (status == CIS_OK) status = key_repository_bind_bytes(stmt, 10U, record->public_material, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 11U, record->lifecycle_state, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 12U, record->owner_object_type, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 13U, record->owner_object_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        key_repository_error(error, status, "key.repository.insert.failed");
    return status;
}

/* 通过期望状态执行比较并交换，避免并发请求覆盖密钥生命周期变化。 */
cis_status_t cis_key_repository_update_state(cis_db_txn_t *txn,
                                              cis_str_view_t key_id,
                                              cis_str_view_t expected_state,
                                              cis_str_view_t new_state,
                                              cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_key_object SET lifecycle_state=?,updated_at=UTC_TIMESTAMP(6) "
        "WHERE key_id=? AND lifecycle_state=?";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !key_repository_text_valid(key_id, 36U) || key_id.len != 36U ||
        !key_repository_text_valid(expected_state, 24U) ||
        !key_repository_text_valid(new_state, 24U) ||
        !key_repository_transition_allowed(expected_state, new_state)) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT, "key.repository.state.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    key_repository_error(error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 0U, new_state, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 1U, key_id, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 2U, expected_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        key_repository_error(error, CIS_ERR_CONFLICT, "key.repository.state_conflict");
        return CIS_ERR_CONFLICT;
    }
    return status;
}


/* 将数据库文本列复制到固定缓冲区；可空列以 NULL 视图返回。 */
static cis_status_t key_repository_read_text(
    cis_db_stmt_t *stmt, size_t index, char *buffer, size_t capacity,
    cis_str_view_t *out, int nullable, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_NULL && nullable) {
        *out = (cis_str_view_t){NULL, 0U};
        return CIS_OK;
    }
    if (value.type != CIS_DB_VALUE_TEXT || value.as.text.data == NULL ||
        value.as.text.len == 0U || value.as.text.len >= capacity ||
        memchr(value.as.text.data, '\0', value.as.text.len) != NULL) {
        key_repository_error(error, CIS_ERR_INTEGRITY,
                             "key.repository.invalid_text_column");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.text.data, value.as.text.len);
    buffer[value.as.text.len] = '\0';
    *out = (cis_str_view_t){buffer, value.as.text.len};
    return CIS_OK;
}

/* 将数据库二进制列复制到固定缓冲区；可空列以 NULL 视图返回。 */
static cis_status_t key_repository_read_bytes(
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
        key_repository_error(error, CIS_ERR_INTEGRITY,
                             "key.repository.invalid_binary_column");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.bytes.data, value.as.bytes.len);
    *out = (cis_str_view_t){(const char *)buffer, value.as.bytes.len};
    return CIS_OK;
}

/* 查询密钥元数据并复制所有列；绝不解封或返回明文私钥。 */
cis_status_t cis_key_repository_find(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_record_buffer_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT key_id,algorithm,key_usage,protection_mode,storage_kind,"
        "lifecycle_state,owner_object_type,owner_object_id,public_material,"
        "encrypted_private_material,private_material_nonce,private_material_tag,"
        "protection_key_id,hardware_key_ref "
        "FROM cis_key_object WHERE key_id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || out_record == NULL ||
        !key_repository_text_valid(key_id, 36U) || key_id.len != 36U) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "key.repository.find.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    key_repository_error(error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, error);
    if (status == CIS_OK)
        status = key_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        key_repository_error(error, CIS_ERR_NOT_FOUND, "key.repository.not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 0U, out_record->key_id,
            sizeof(out_record->key_id), &out_record->record.key_id, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 1U, out_record->algorithm,
            sizeof(out_record->algorithm), &out_record->record.algorithm, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 2U, out_record->key_usage,
            sizeof(out_record->key_usage), &out_record->record.key_usage, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 3U, out_record->protection_mode,
            sizeof(out_record->protection_mode), &out_record->record.protection_mode, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 4U, out_record->storage_kind,
            sizeof(out_record->storage_kind), &out_record->record.storage_kind, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 5U, out_record->lifecycle_state,
            sizeof(out_record->lifecycle_state), &out_record->record.lifecycle_state, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 6U, out_record->owner_object_type,
            sizeof(out_record->owner_object_type), &out_record->record.owner_object_type, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 7U, out_record->owner_object_id,
            sizeof(out_record->owner_object_id), &out_record->record.owner_object_id, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_bytes(stmt, 8U, out_record->public_material,
            sizeof(out_record->public_material), &out_record->record.public_material, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_bytes(stmt, 9U, out_record->encrypted_private_material,
            sizeof(out_record->encrypted_private_material),
            &out_record->record.encrypted_private_material, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_bytes(stmt, 10U, out_record->private_material_nonce,
            sizeof(out_record->private_material_nonce),
            &out_record->record.private_material_nonce, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_bytes(stmt, 11U, out_record->private_material_tag,
            sizeof(out_record->private_material_tag),
            &out_record->record.private_material_tag, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 12U, out_record->protection_key_id,
            sizeof(out_record->protection_key_id), &out_record->record.protection_key_id, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_bytes(stmt, 13U, out_record->hardware_key_ref,
            sizeof(out_record->hardware_key_ref), &out_record->record.hardware_key_ref, 1, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) {
        memset(out_record, 0, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            key_repository_error(error, status, "key.repository.find_failed");
    }
    return status;
}


/* 绑定分页参数；筛选条件使用 SQL NULL 表示不过滤。 */
static cis_status_t key_repository_bind_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t number, cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

/* 按 KEY-ID 查询非敏感摘要；SQL 不选择私钥密文、保护密钥 ID 或硬件句柄。 */
cis_status_t cis_key_repository_find_summary(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_list_record_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT key_id,algorithm,key_usage,protection_mode,storage_kind,"
        "lifecycle_state,owner_object_type,owner_object_id "
        "FROM cis_key_object WHERE key_id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || out_record == NULL ||
        !key_repository_text_valid(key_id, 36U) || key_id.len != 36U) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "key.repository.find_summary.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        status = CIS_ERR_NOT_FOUND;
        key_repository_error(error, status, "key.repository.not_found");
    }
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 0U, out_record->key_id_buffer,
            sizeof(out_record->key_id_buffer), &out_record->key_id, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 1U, out_record->algorithm_buffer,
            sizeof(out_record->algorithm_buffer), &out_record->algorithm, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 2U, out_record->key_usage_buffer,
            sizeof(out_record->key_usage_buffer), &out_record->key_usage, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 3U, out_record->protection_mode_buffer,
            sizeof(out_record->protection_mode_buffer), &out_record->protection_mode, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 4U, out_record->storage_kind_buffer,
            sizeof(out_record->storage_kind_buffer), &out_record->storage_kind, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 5U, out_record->lifecycle_state_buffer,
            sizeof(out_record->lifecycle_state_buffer), &out_record->lifecycle_state, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 6U, out_record->owner_object_type_buffer,
            sizeof(out_record->owner_object_type_buffer), &out_record->owner_object_type, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 7U, out_record->owner_object_id_buffer,
            sizeof(out_record->owner_object_id_buffer), &out_record->owner_object_id, 1, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) memset(out_record, 0, sizeof(*out_record));
    else key_repository_error(error, CIS_OK, "ok");
    return status;
}

/* 在写事务中锁定 KEY-ID 对应的非敏感摘要；SQL 不选择私钥密文、保护密钥 ID 或硬件句柄。 */
cis_status_t cis_key_repository_find_summary_for_update(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_list_record_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT key_id,algorithm,key_usage,protection_mode,storage_kind,"
        "lifecycle_state,owner_object_type,owner_object_id "
        "FROM cis_key_object WHERE key_id=? FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || out_record == NULL ||
        !key_repository_text_valid(key_id, 36U) || key_id.len != 36U) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "key.repository.find_summary.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        status = CIS_ERR_NOT_FOUND;
        key_repository_error(error, status, "key.repository.not_found");
    }
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 0U, out_record->key_id_buffer,
            sizeof(out_record->key_id_buffer), &out_record->key_id, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 1U, out_record->algorithm_buffer,
            sizeof(out_record->algorithm_buffer), &out_record->algorithm, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 2U, out_record->key_usage_buffer,
            sizeof(out_record->key_usage_buffer), &out_record->key_usage, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 3U, out_record->protection_mode_buffer,
            sizeof(out_record->protection_mode_buffer), &out_record->protection_mode, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 4U, out_record->storage_kind_buffer,
            sizeof(out_record->storage_kind_buffer), &out_record->storage_kind, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 5U, out_record->lifecycle_state_buffer,
            sizeof(out_record->lifecycle_state_buffer), &out_record->lifecycle_state, 0, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 6U, out_record->owner_object_type_buffer,
            sizeof(out_record->owner_object_type_buffer), &out_record->owner_object_type, 1, error);
    if (status == CIS_OK)
        status = key_repository_read_text(stmt, 7U, out_record->owner_object_id_buffer,
            sizeof(out_record->owner_object_id_buffer), &out_record->owner_object_id, 1, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) memset(out_record, 0, sizeof(*out_record));
    else key_repository_error(error, CIS_OK, "ok");
    return status;
}

/* 分页列出不含密钥材料的摘要投影；列表查询永不读取私钥密文或硬件句柄。 */
cis_status_t cis_key_repository_list(
    cis_db_txn_t *txn, cis_str_view_t key_usage, cis_str_view_t lifecycle_state,
    uint64_t offset, cis_key_list_record_t *records, size_t capacity,
    size_t *out_count, cis_error_t *error)
{
    static const char sql[] =
        "SELECT key_id,algorithm,key_usage,protection_mode,storage_kind,"
        "lifecycle_state,owner_object_type,owner_object_id "
        "FROM cis_key_object WHERE (? IS NULL OR key_usage=?) "
        "AND (? IS NULL OR lifecycle_state=?) "
        "ORDER BY created_at DESC,key_id ASC LIMIT ? OFFSET ?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    size_t count = 0U;
    size_t i;
    cis_db_value_t null_value;
    if (out_count != NULL) *out_count = 0U;
    if (txn == NULL || records == NULL || out_count == NULL ||
        capacity == 0U || capacity > 100U ||
        (key_usage.data == NULL && key_usage.len != 0U) ||
        (lifecycle_state.data == NULL && lifecycle_state.len != 0U) ||
        (key_usage.data != NULL && !key_repository_text_valid(key_usage, 32U)) ||
        (lifecycle_state.data != NULL &&
         !key_repository_text_valid(lifecycle_state, 24U))) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "key.repository.list.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
    memset(&null_value, 0, sizeof(null_value));
    null_value.type = CIS_DB_VALUE_NULL;
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) {
        cis_db_value_t value;
        if (key_usage.data == NULL) value = null_value;
        else { memset(&value, 0, sizeof(value)); value.type = CIS_DB_VALUE_TEXT; value.as.text = key_usage; }
        status = cis_db_stmt_bind(stmt, 0U, &value, error);
        if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 1U, &value, error);
    }
    if (status == CIS_OK) {
        cis_db_value_t value;
        if (lifecycle_state.data == NULL) value = null_value;
        else { memset(&value, 0, sizeof(value)); value.type = CIS_DB_VALUE_TEXT; value.as.text = lifecycle_state; }
        status = cis_db_stmt_bind(stmt, 2U, &value, error);
        if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 3U, &value, error);
    }
    if (status == CIS_OK) status = key_repository_bind_u64(stmt, 4U, (uint64_t)capacity, error);
    if (status == CIS_OK) status = key_repository_bind_u64(stmt, 5U, offset, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    while (status == CIS_OK && count < capacity) {
        status = cis_db_stmt_fetch(stmt, &fetched, error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        status = key_repository_read_text(stmt, 0U, records[count].key_id_buffer,
            sizeof(records[count].key_id_buffer), &records[count].key_id, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 1U, records[count].algorithm_buffer,
                sizeof(records[count].algorithm_buffer), &records[count].algorithm, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 2U, records[count].key_usage_buffer,
                sizeof(records[count].key_usage_buffer), &records[count].key_usage, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 3U, records[count].protection_mode_buffer,
                sizeof(records[count].protection_mode_buffer), &records[count].protection_mode, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 4U, records[count].storage_kind_buffer,
                sizeof(records[count].storage_kind_buffer), &records[count].storage_kind, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 5U, records[count].lifecycle_state_buffer,
                sizeof(records[count].lifecycle_state_buffer), &records[count].lifecycle_state, 0, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 6U, records[count].owner_object_type_buffer,
                sizeof(records[count].owner_object_type_buffer), &records[count].owner_object_type, 1, error);
        if (status == CIS_OK)
            status = key_repository_read_text(stmt, 7U, records[count].owner_object_id_buffer,
                sizeof(records[count].owner_object_id_buffer), &records[count].owner_object_id, 1, error);
        if (status == CIS_OK) ++count;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK) {
        *out_count = count;
        key_repository_error(error, CIS_OK, "ok");
    } else {
        for (i = 0U; i < capacity; ++i) memset(&records[i], 0, sizeof(records[i]));
        if (error != NULL && error->code == CIS_OK)
            key_repository_error(error, status, "key.repository.list.failed");
    }
    return status;
}

/* 清除软件私钥密文及在线保护元数据；KEY-ID 和业务关联历史永久保留。 */
cis_status_t cis_key_repository_destroy_software_material(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_key_object SET lifecycle_state='DESTROYED',"
        "encrypted_private_material=NULL,private_material_nonce=NULL,"
        "private_material_tag=NULL,protection_key_id=NULL,"
        "destroyed_at=UTC_TIMESTAMP(6),updated_at=UTC_TIMESTAMP(6) "
        "WHERE key_id=? AND lifecycle_state=? AND storage_kind='SOFTWARE' "
        "AND encrypted_private_material IS NOT NULL";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !key_repository_text_valid(key_id, 36U) || key_id.len != 36U ||
        !key_repository_text_valid(expected_state, 24U) ||
        !((expected_state.len == 6U && memcmp(expected_state.data, "ACTIVE", 6U) == 0) ||
          (expected_state.len == 10U && memcmp(expected_state.data, "DESTROYING", 10U) == 0))) {
        key_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                             "key.repository.destroy.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    key_repository_error(error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 0U, key_id, error);
    if (status == CIS_OK) status = key_repository_bind_text(stmt, 1U, expected_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        key_repository_error(error, CIS_ERR_CONFLICT,
                             "key.repository.destroy.state_conflict");
        return CIS_ERR_CONFLICT;
    }
    return status;
}
