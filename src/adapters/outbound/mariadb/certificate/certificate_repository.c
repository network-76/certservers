/* 中文模块说明：MariaDB X.509 证书 Repository；证书 DER 是公开材料，不读取或保存私钥。 */
#include "certservers/modules/certificate/ports/certificate_repository.h"
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

/* 设置稳定错误键，不泄漏 SQL、证书内容或绑定值。 */
static void certificate_repository_error(cis_error_t *error,
                                         cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验文本视图，拒绝空值、超长值和内嵌 NUL。 */
static int certificate_repository_text_valid(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 绑定文本参数；语句层复制输入内容。 */
static cis_status_t certificate_repository_bind_text(
    cis_db_stmt_t *stmt, size_t index, cis_str_view_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_TEXT;
    parameter.as.text = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 绑定二进制参数；证书 DER、指纹和序列号不得经过文本编码。 */
static cis_status_t certificate_repository_bind_bytes(
    cis_db_stmt_t *stmt, size_t index, cis_bytes_view_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_BYTES;
    parameter.as.bytes = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 绑定无符号整数参数，用于 UTC Unix 秒时间戳。 */
static cis_status_t certificate_repository_bind_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 绑定 SQL NULL，用于 PEM/CSR 模式下不存在的平台私钥 ID。 */
static cis_status_t certificate_repository_bind_null(
    cis_db_stmt_t *stmt, size_t index, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_NULL;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 将当前结果列复制到调用方文本缓冲区，防止下一次 fetch 后视图失效。 */
static cis_status_t certificate_repository_read_text(
    cis_db_stmt_t *stmt, size_t column, char *buffer, size_t capacity,
    cis_str_view_t *out_value, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, column, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_NULL) {
        out_value->data = NULL;
        out_value->len = 0U;
        return CIS_OK;
    }
    if (value.type != CIS_DB_VALUE_TEXT || value.as.text.len >= capacity) {
        certificate_repository_error(error, CIS_ERR_INTEGRITY,
                                      "certificate.repository.text_column_invalid");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.text.data, value.as.text.len);
    buffer[value.as.text.len] = '\0';
    out_value->data = buffer;
    out_value->len = value.as.text.len;
    return CIS_OK;
}

/* 将当前结果列复制到调用方二进制缓冲区。 */
static cis_status_t certificate_repository_read_bytes(
    cis_db_stmt_t *stmt, size_t column, uint8_t *buffer, size_t capacity,
    cis_bytes_view_t *out_value, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, column, &value, error);
    if (status != CIS_OK) return status;
    if (value.type != CIS_DB_VALUE_BYTES || value.as.bytes.len > capacity) {
        certificate_repository_error(error, CIS_ERR_INTEGRITY,
                                      "certificate.repository.binary_column_invalid");
        return CIS_ERR_INTEGRITY;
    }
    if (value.as.bytes.len != 0U)
        memcpy(buffer, value.as.bytes.data, value.as.bytes.len);
    out_value->data = buffer;
    out_value->len = value.as.bytes.len;
    return CIS_OK;
}

/* 读取 UTC Unix 秒列；数据库视图只在当前行有效。 */
static cis_status_t certificate_repository_read_u64(
    cis_db_stmt_t *stmt, size_t column, uint64_t *out_value, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, column, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) {
        *out_value = value.as.u64;
        return CIS_OK;
    }
    if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        *out_value = (uint64_t)value.as.i64;
        return CIS_OK;
    }
    certificate_repository_error(error, CIS_ERR_INTEGRITY,
                                  "certificate.repository.timestamp_invalid");
    return CIS_ERR_INTEGRITY;
}

/* 校验证书记录结构和 DER 长度，避免向数据库写入不完整或越界材料。 */
static cis_status_t certificate_repository_validate(
    const cis_certificate_record_t *record, cis_error_t *error)
{
    static const char *const kinds[] = {
        "ISSUER_ROOT", "ISSUER_INTERMEDIATE", "BUSINESS",
        "SELF_SIGNED", "PLATFORM_SYSTEM"
    };
    size_t i;
    int kind_valid = 0;
    if (record == NULL ||
        !certificate_repository_text_valid(record->certificate_id, 36U) ||
        record->certificate_id.len != 36U ||
        !certificate_repository_text_valid(record->certificate_kind, 32U) ||
        !certificate_repository_text_valid(record->issuer_instance_id, 36U) ||
        record->issuer_instance_id.len != 36U ||
        record->serial_number.data == NULL || record->serial_number.len == 0U ||
        record->serial_number.len > 20U ||
        record->subject_dn_der.data == NULL || record->subject_dn_der.len == 0U ||
        record->subject_dn_der.len > 2048U ||
        record->issuer_dn_der.data == NULL || record->issuer_dn_der.len == 0U ||
        record->issuer_dn_der.len > 2048U ||
        record->not_before_unix == 0U ||
        record->not_after_unix <= record->not_before_unix ||
        !certificate_repository_text_valid(record->signature_algorithm, 32U) ||
        record->signature_algorithm.len != 12U ||
        memcmp(record->signature_algorithm.data, "SM2_WITH_SM3", 12U) != 0 ||
        !certificate_repository_text_valid(record->public_key_algorithm, 16U) ||
        record->public_key_algorithm.len != 3U ||
        memcmp(record->public_key_algorithm.data, "SM2", 3U) != 0 ||
        !certificate_repository_text_valid(record->signing_key_id, 36U) ||
        record->signing_key_id.len != 36U ||
        record->public_key_fingerprint.data == NULL ||
        record->public_key_fingerprint.len != 32U ||
        record->certificate_fingerprint.data == NULL ||
        record->certificate_fingerprint.len != 32U ||
        record->certificate_der.data == NULL || record->certificate_der.len == 0U ||
        record->certificate_der.len > CIS_CRYPTO_X509_CERTIFICATE_DER_MAX ||
        !certificate_repository_text_valid(record->lifecycle_state, 24U) ||
        record->lifecycle_state.len != 6U ||
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) != 0) {
        certificate_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                     "certificate.repository.record_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    for (i = 0U; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
        if (record->certificate_kind.len == strlen(kinds[i]) &&
            memcmp(record->certificate_kind.data, kinds[i],
                   record->certificate_kind.len) == 0) kind_valid = 1;
    }
    if (!kind_valid ||
        ((record->subject_key_id.data == NULL && record->subject_key_id.len != 0U) ||
         (record->subject_key_id.data != NULL &&
          (record->subject_key_id.len != 36U ||
           memchr(record->subject_key_id.data, '\0', record->subject_key_id.len) != NULL)))) {
        certificate_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                     "certificate.repository.kind_or_key_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    return CIS_OK;
}

/* 插入完整 X.509 证书记录；证书 DER 与指纹在同一事务内提交。 */
cis_status_t cis_certificate_repository_insert(
    cis_db_txn_t *txn, const cis_certificate_record_t *record,
    cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_certificate (certificate_id,certificate_kind,issuer_instance_id,"
        "serial_number,subject_dn_der,issuer_dn_der,not_before,not_after,signature_algorithm,"
        "public_key_algorithm,subject_key_id,signing_key_id,public_key_fingerprint,"
        "certificate_fingerprint,certificate_der,lifecycle_state) "
        "VALUES (?,?,?,?,?,?,FROM_UNIXTIME(?),FROM_UNIXTIME(?),?,?,?,?,?,?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL) {
        certificate_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                     "certificate.repository.insert_txn_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = certificate_repository_validate(record, error);
    if (status != CIS_OK) return status;
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 0U, record->certificate_id, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 1U, record->certificate_kind, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 2U, record->issuer_instance_id, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 3U, record->serial_number, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 4U, record->subject_dn_der, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 5U, record->issuer_dn_der, error);
    if (status == CIS_OK) status = certificate_repository_bind_u64(stmt, 6U, record->not_before_unix, error);
    if (status == CIS_OK) status = certificate_repository_bind_u64(stmt, 7U, record->not_after_unix, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 8U, record->signature_algorithm, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 9U, record->public_key_algorithm, error);
    if (status == CIS_OK) {
        if (record->subject_key_id.data != NULL)
            status = certificate_repository_bind_text(stmt, 10U, record->subject_key_id, error);
        else status = certificate_repository_bind_null(stmt, 10U, error);
    }
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 11U, record->signing_key_id, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 12U, record->public_key_fingerprint, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 13U, record->certificate_fingerprint, error);
    if (status == CIS_OK) status = certificate_repository_bind_bytes(stmt, 14U, record->certificate_der, error);
    if (status == CIS_OK) status = certificate_repository_bind_text(stmt, 15U, record->lifecycle_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        certificate_repository_error(error, status, "certificate.repository.insert_failed");
    return status;
}

/* 从当前数据库行复制所有证书字段；可选 subject KEY-ID 保留 SQL NULL 语义。 */
static cis_status_t certificate_repository_read_record(
    cis_db_stmt_t *stmt, cis_certificate_record_buffer_t *out_record,
    cis_error_t *error)
{
    cis_status_t status;
    status = certificate_repository_read_text(stmt, 0U, out_record->certificate_id,
        sizeof(out_record->certificate_id), &out_record->record.certificate_id, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 1U,
        out_record->certificate_kind, sizeof(out_record->certificate_kind),
        &out_record->record.certificate_kind, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 2U,
        out_record->issuer_instance_id, sizeof(out_record->issuer_instance_id),
        &out_record->record.issuer_instance_id, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 3U,
        out_record->serial_number, sizeof(out_record->serial_number),
        &out_record->record.serial_number, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 4U,
        out_record->subject_dn_der, sizeof(out_record->subject_dn_der),
        &out_record->record.subject_dn_der, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 5U,
        out_record->issuer_dn_der, sizeof(out_record->issuer_dn_der),
        &out_record->record.issuer_dn_der, error);
    if (status == CIS_OK) status = certificate_repository_read_u64(stmt, 6U,
        &out_record->record.not_before_unix, error);
    if (status == CIS_OK) status = certificate_repository_read_u64(stmt, 7U,
        &out_record->record.not_after_unix, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 8U,
        out_record->signature_algorithm, sizeof(out_record->signature_algorithm),
        &out_record->record.signature_algorithm, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 9U,
        out_record->public_key_algorithm, sizeof(out_record->public_key_algorithm),
        &out_record->record.public_key_algorithm, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 10U,
        out_record->subject_key_id, sizeof(out_record->subject_key_id),
        &out_record->record.subject_key_id, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 11U,
        out_record->signing_key_id, sizeof(out_record->signing_key_id),
        &out_record->record.signing_key_id, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 12U,
        out_record->public_key_fingerprint, sizeof(out_record->public_key_fingerprint),
        &out_record->record.public_key_fingerprint, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 13U,
        out_record->certificate_fingerprint, sizeof(out_record->certificate_fingerprint),
        &out_record->record.certificate_fingerprint, error);
    if (status == CIS_OK) status = certificate_repository_read_bytes(stmt, 14U,
        out_record->certificate_der, sizeof(out_record->certificate_der),
        &out_record->record.certificate_der, error);
    if (status == CIS_OK) status = certificate_repository_read_text(stmt, 15U,
        out_record->lifecycle_state, sizeof(out_record->lifecycle_state),
        &out_record->record.lifecycle_state, error);
    return status;
}

/* 按固定投影读取证书记录，避免 Repository 返回内部数据库主键。 */
static cis_status_t certificate_repository_find_by_sql(
    cis_db_txn_t *txn, cis_str_view_t sql, cis_str_view_t first_text,
    cis_bytes_view_t second_bytes, int has_second_bytes,
    cis_certificate_record_buffer_t *out_record, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || !certificate_repository_text_valid(first_text, 36U) ||
        first_text.len != 36U || out_record == NULL ||
        (has_second_bytes && (second_bytes.data == NULL ||
                              second_bytes.len == 0U || second_bytes.len > 20U))) {
        certificate_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                     "certificate.repository.find_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, sql, &stmt, error);
    if (status == CIS_OK)
        status = certificate_repository_bind_text(stmt, 0U, first_text, error);
    if (status == CIS_OK && has_second_bytes)
        status = certificate_repository_bind_bytes(stmt, 1U, second_bytes, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        status = CIS_ERR_NOT_FOUND;
        certificate_repository_error(error, status, "certificate.repository.not_found");
    }
    if (status == CIS_OK)
        status = certificate_repository_read_record(stmt, out_record, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && status != CIS_ERR_NOT_FOUND) {
        memset(out_record, 0, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            certificate_repository_error(error, status, "certificate.repository.find_failed");
    }
    return status;
}

/* 按唯一证书 ID 查询完整公开证书材料。 */
cis_status_t cis_certificate_repository_find(
    cis_db_txn_t *txn, cis_str_view_t certificate_id,
    cis_certificate_record_buffer_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT certificate_id,certificate_kind,issuer_instance_id,serial_number,"
        "subject_dn_der,issuer_dn_der,CAST(UNIX_TIMESTAMP(not_before) AS UNSIGNED),"
        "CAST(UNIX_TIMESTAMP(not_after) AS UNSIGNED),signature_algorithm,public_key_algorithm,"
        "subject_key_id,signing_key_id,public_key_fingerprint,certificate_fingerprint,"
        "certificate_der,lifecycle_state FROM cis_certificate WHERE certificate_id=?";
    return certificate_repository_find_by_sql(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, certificate_id,
        (cis_bytes_view_t){NULL, 0U}, 0, out_record, error);
}

/* 按签发实例和序列号查询证书，重复请求可据此核实已提交结果。 */
cis_status_t cis_certificate_repository_find_by_serial(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_bytes_view_t serial_number,
    cis_certificate_record_buffer_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT certificate_id,certificate_kind,issuer_instance_id,serial_number,"
        "subject_dn_der,issuer_dn_der,CAST(UNIX_TIMESTAMP(not_before) AS UNSIGNED),"
        "CAST(UNIX_TIMESTAMP(not_after) AS UNSIGNED),signature_algorithm,public_key_algorithm,"
        "subject_key_id,signing_key_id,public_key_fingerprint,certificate_fingerprint,"
        "certificate_der,lifecycle_state FROM cis_certificate "
        "WHERE issuer_instance_id=? AND serial_number=?";
    return certificate_repository_find_by_sql(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, issuer_instance_id,
        serial_number, 1, out_record, error);
}
