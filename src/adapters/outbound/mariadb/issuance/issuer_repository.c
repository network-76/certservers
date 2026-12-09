/* 中文模块说明：MariaDB 签发实例与签发配置版本 Repository；签发私钥只通过 KEY-ID 引用。 */
#include "certservers/modules/issuance/ports/issuer_repository.h"
#include "certservers/modules/issuance/domain/issuer_state.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

/* 设置稳定错误键，不泄漏 SQL、签发配置或密钥引用。 */
static void issuer_repository_error(cis_error_t *error,
                                    cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验文本视图，拒绝空值、超长值和内嵌 NUL。 */
static int issuer_repository_text_valid(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 绑定文本参数；语句层复制输入数据。 */
static cis_status_t issuer_repository_bind_text(
    cis_db_stmt_t *stmt, size_t index, cis_str_view_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_TEXT;
    parameter.as.text = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 绑定无符号整数参数。 */
static cis_status_t issuer_repository_bind_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 绑定 SQL NULL，表示根实例没有上级或尚未登记签发证书。 */
static cis_status_t issuer_repository_bind_null(
    cis_db_stmt_t *stmt, size_t index, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_NULL;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 读取文本列并复制到调用方缓冲区；SQL NULL 转换为 NULL/0 视图。 */
static cis_status_t issuer_repository_read_text(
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
        issuer_repository_error(error, CIS_ERR_INTEGRITY,
                                "issuer.repository.text_column_invalid");
        return CIS_ERR_INTEGRITY;
    }
    memcpy(buffer, value.as.text.data, value.as.text.len);
    buffer[value.as.text.len] = '\0';
    out_value->data = buffer;
    out_value->len = value.as.text.len;
    return CIS_OK;
}

/* 读取无符号整数列并拒绝负数或不匹配的数据库类型。 */
static cis_status_t issuer_repository_read_u64(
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
    issuer_repository_error(error, CIS_ERR_INTEGRITY,
                            "issuer.repository.integer_column_invalid");
    return CIS_ERR_INTEGRITY;
}

/* 检查签发实例允许的状态迁移，禁止普通 Repository 调用跳过初始化阶段。 */
/* 将数据库状态文本严格映射为领域枚举，拒绝未知状态。 */
static cis_issuer_state_t issuer_repository_parse_state(cis_str_view_t state)
{
    if (state.data == NULL) return 0;
    if (state.len == 5U && memcmp(state.data, "DRAFT", 5U) == 0)
        return CIS_ISSUER_STATE_DRAFT;
    if (state.len == 9U && memcmp(state.data, "KEY_READY", 9U) == 0)
        return CIS_ISSUER_STATE_KEY_READY;
    if (state.len == 6U && memcmp(state.data, "ACTIVE", 6U) == 0)
        return CIS_ISSUER_STATE_ACTIVE;
    if (state.len == 9U && memcmp(state.data, "SUSPENDED", 9U) == 0)
        return CIS_ISSUER_STATE_SUSPENDED;
    if (state.len == 7U && memcmp(state.data, "RETIRED", 7U) == 0)
        return CIS_ISSUER_STATE_RETIRED;
    return 0;
}
/* Repository 与领域状态机共用迁移规则，SQL 仍以 expected_state 做并发 CAS。 */
static int issuer_repository_instance_transition_allowed(
    cis_str_view_t expected, cis_str_view_t next)
{
    cis_issuer_state_t current_state = issuer_repository_parse_state(expected);
    cis_issuer_state_t next_state = issuer_repository_parse_state(next);
    return current_state != 0 && next_state != 0 &&
        cis_issuer_state_transition(current_state, next_state, NULL) == CIS_OK;
}

/* 插入根/下级签发实例；签发密钥必须已由密钥模块生成并登记。 */
cis_status_t cis_issuer_repository_insert_instance(
    cis_db_txn_t *txn, const cis_issuer_instance_record_t *record,
    cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_issuer_instance (issuer_instance_id,instance_name,instance_type,"
        "lifecycle_state,parent_issuer_instance_id,signing_key_id,issuer_certificate_id) "
        "VALUES (?,?,?,?,?,?,NULL)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    int root, intermediate;
    if (txn == NULL || record == NULL ||
        !issuer_repository_text_valid(record->issuer_instance_id, 36U) ||
        record->issuer_instance_id.len != 36U ||
        !issuer_repository_text_valid(record->instance_name, 128U) ||
        !issuer_repository_text_valid(record->instance_type, 16U) ||
        !issuer_repository_text_valid(record->lifecycle_state, 24U) ||
        record->lifecycle_state.len != 5U ||
        memcmp(record->lifecycle_state.data, "DRAFT", 5U) != 0 ||
        !issuer_repository_text_valid(record->signing_key_id, 36U) ||
        record->signing_key_id.len != 36U) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.instance_insert_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    root = record->instance_type.len == 4U &&
           memcmp(record->instance_type.data, "ROOT", 4U) == 0;
    intermediate = record->instance_type.len == 12U &&
                   memcmp(record->instance_type.data, "INTERMEDIATE", 12U) == 0;
    if ((!root && !intermediate) ||
        (root && record->parent_issuer_instance_id.data != NULL) ||
        (intermediate &&
         (!issuer_repository_text_valid(record->parent_issuer_instance_id, 36U) ||
          record->parent_issuer_instance_id.len != 36U))) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.instance_parent_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, record->issuer_instance_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, record->instance_name, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 2U, record->instance_type, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 3U, record->lifecycle_state, error);
    if (status == CIS_OK) {
        if (root) status = issuer_repository_bind_null(stmt, 4U, error);
        else status = issuer_repository_bind_text(stmt, 4U, record->parent_issuer_instance_id, error);
    }
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 5U, record->signing_key_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && error != NULL && error->code == CIS_OK)
        issuer_repository_error(error, status, "issuer.repository.instance_insert_failed");
    return status;
}

/* 按稳定 ID 查询签发实例，复制可选上级和证书引用。 */
cis_status_t cis_issuer_repository_find_instance(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_issuer_instance_record_buffer_t *out_record, cis_error_t *error)
{
    static const char sql[] =
        "SELECT issuer_instance_id,instance_name,instance_type,lifecycle_state,"
        "parent_issuer_instance_id,signing_key_id,issuer_certificate_id "
        "FROM cis_issuer_instance WHERE issuer_instance_id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || !issuer_repository_text_valid(issuer_instance_id, 36U) ||
        issuer_instance_id.len != 36U || out_record == NULL) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.instance_find_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, issuer_instance_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        status = CIS_ERR_NOT_FOUND;
        issuer_repository_error(error, status, "issuer.repository.instance_not_found");
    }
    if (status == CIS_OK) {
        status = issuer_repository_read_text(stmt, 0U, out_record->issuer_instance_id,
            sizeof(out_record->issuer_instance_id), &out_record->record.issuer_instance_id, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 1U,
            out_record->instance_name, sizeof(out_record->instance_name),
            &out_record->record.instance_name, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 2U,
            out_record->instance_type, sizeof(out_record->instance_type),
            &out_record->record.instance_type, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 3U,
            out_record->lifecycle_state, sizeof(out_record->lifecycle_state),
            &out_record->record.lifecycle_state, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 4U,
            out_record->parent_issuer_instance_id, sizeof(out_record->parent_issuer_instance_id),
            &out_record->record.parent_issuer_instance_id, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 5U,
            out_record->signing_key_id, sizeof(out_record->signing_key_id),
            &out_record->record.signing_key_id, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 6U,
            out_record->issuer_certificate_id, sizeof(out_record->issuer_certificate_id),
            &out_record->record.issuer_certificate_id, error);
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && status != CIS_ERR_NOT_FOUND) {
        memset(out_record, 0, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            issuer_repository_error(error, status, "issuer.repository.instance_find_failed");
    }
    return status;
}

/* 以期望状态比较并交换签发实例生命周期，避免并发激活或停用覆盖。 */
cis_status_t cis_issuer_repository_update_instance_state(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_issuer_instance SET lifecycle_state=?,updated_at=UTC_TIMESTAMP(6) "
        "WHERE issuer_instance_id=? AND lifecycle_state=?";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !issuer_repository_text_valid(issuer_instance_id, 36U) ||
        issuer_instance_id.len != 36U ||
        !issuer_repository_text_valid(expected_state, 24U) ||
        !issuer_repository_text_valid(new_state, 24U) ||
        !issuer_repository_instance_transition_allowed(expected_state, new_state)) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.instance_transition_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, new_state, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, issuer_instance_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 2U, expected_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        status = CIS_ERR_CONFLICT;
        issuer_repository_error(error, status, "issuer.repository.instance_state_conflict");
    }
    return status;
}

/* 将签发实例与唯一签发证书绑定；必须先进入 KEY_READY。 */
cis_status_t cis_issuer_repository_set_instance_certificate(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_str_view_t certificate_id, cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_issuer_instance SET issuer_certificate_id=?,updated_at=UTC_TIMESTAMP(6) "
        "WHERE issuer_instance_id=? AND issuer_certificate_id IS NULL "
        "AND lifecycle_state='KEY_READY'";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !issuer_repository_text_valid(issuer_instance_id, 36U) ||
        issuer_instance_id.len != 36U ||
        !issuer_repository_text_valid(certificate_id, 36U) ||
        certificate_id.len != 36U) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.certificate_binding_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, certificate_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, issuer_instance_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        status = CIS_ERR_CONFLICT;
        issuer_repository_error(error, status, "issuer.repository.certificate_binding_conflict");
    }
    return status;
}

/* 插入已启用的签发配置逻辑对象；版本内容由独立不可变版本表管理。 */
cis_status_t cis_issuer_repository_insert_profile(
    cis_db_txn_t *txn, const cis_issuer_profile_record_t *record,
    cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_issuer_profile (issuer_profile_id,profile_name,lifecycle_state) "
        "VALUES (?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || record == NULL ||
        !issuer_repository_text_valid(record->issuer_profile_id, 36U) ||
        record->issuer_profile_id.len != 36U ||
        !issuer_repository_text_valid(record->profile_name, 128U) ||
        record->lifecycle_state.data == NULL ||
        record->lifecycle_state.len != 6U ||
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) != 0) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.profile_insert_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, record->issuer_profile_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, record->profile_name, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 2U, record->lifecycle_state, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 插入 DRAFT 签发配置版本；数据库 CHECK 再次校验 JSON 和有效期范围。 */
cis_status_t cis_issuer_repository_insert_profile_version(
    cis_db_txn_t *txn, const cis_issuer_profile_version_record_t *record,
    cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_issuer_profile_version (issuer_profile_version_id,issuer_profile_id,"
        "version_no,lifecycle_state,signature_algorithm,default_validity_seconds,"
        "max_validity_seconds,key_usage_mask,extended_key_usage_mask,serial_number_strategy,"
        "subject_policy_json,san_policy_json,crl_distribution_point_url,ocsp_responder_url) "
        "VALUES (?,?,?,'DRAFT',?,?,?,?,?,?,?,?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || record == NULL ||
        !issuer_repository_text_valid(record->issuer_profile_version_id, 36U) ||
        record->issuer_profile_version_id.len != 36U ||
        !issuer_repository_text_valid(record->issuer_profile_id, 36U) ||
        record->issuer_profile_id.len != 36U || record->version_no == 0U ||
        !issuer_repository_text_valid(record->signature_algorithm, 32U) ||
        record->signature_algorithm.len != 12U ||
        memcmp(record->signature_algorithm.data, "SM2_WITH_SM3", 12U) != 0 ||
        record->default_validity_seconds == 0U ||
        record->max_validity_seconds < record->default_validity_seconds ||
        record->key_usage_mask == 0U ||
        !issuer_repository_text_valid(record->serial_number_strategy, 24U) ||
        record->serial_number_strategy.len != 10U ||
        memcmp(record->serial_number_strategy.data, "RANDOM_159", 10U) != 0 ||
        !issuer_repository_text_valid(record->subject_policy_json, 4096U) ||
        !issuer_repository_text_valid(record->san_policy_json, 4096U) ||
        (record->crl_distribution_point_url.data != NULL &&
         (record->crl_distribution_point_url.len > 512U ||
          memchr(record->crl_distribution_point_url.data, '\0',
                 record->crl_distribution_point_url.len) != NULL)) ||
        (record->ocsp_responder_url.data != NULL &&
         (record->ocsp_responder_url.len > 512U ||
          memchr(record->ocsp_responder_url.data, '\0',
                 record->ocsp_responder_url.len) != NULL))) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.profile_version_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, record->issuer_profile_version_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, record->issuer_profile_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_u64(stmt, 2U, record->version_no, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 3U, record->signature_algorithm, error);
    if (status == CIS_OK) status = issuer_repository_bind_u64(stmt, 4U, record->default_validity_seconds, error);
    if (status == CIS_OK) status = issuer_repository_bind_u64(stmt, 5U, record->max_validity_seconds, error);
    if (status == CIS_OK) status = issuer_repository_bind_u64(stmt, 6U, record->key_usage_mask, error);
    if (status == CIS_OK) status = issuer_repository_bind_u64(stmt, 7U, record->extended_key_usage_mask, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 8U, record->serial_number_strategy, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 9U, record->subject_policy_json, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 10U, record->san_policy_json, error);
    if (status == CIS_OK) {
        if (record->crl_distribution_point_url.data != NULL)
            status = issuer_repository_bind_text(stmt, 11U, record->crl_distribution_point_url, error);
        else status = issuer_repository_bind_null(stmt, 11U, error);
    }
    if (status == CIS_OK) {
        if (record->ocsp_responder_url.data != NULL)
            status = issuer_repository_bind_text(stmt, 12U, record->ocsp_responder_url, error);
        else status = issuer_repository_bind_null(stmt, 12U, error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 按版本 ID 查询完整签发配置；返回 JSON 视图指向调用方复制缓冲区。 */
cis_status_t cis_issuer_repository_find_profile_version(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_issuer_profile_version_record_buffer_t *out_record,
    cis_error_t *error)
{
    static const char sql[] =
        "SELECT issuer_profile_version_id,issuer_profile_id,version_no,lifecycle_state,"
        "signature_algorithm,default_validity_seconds,max_validity_seconds,key_usage_mask,"
        "extended_key_usage_mask,serial_number_strategy,subject_policy_json,san_policy_json,"
        "crl_distribution_point_url,ocsp_responder_url "
        "FROM cis_issuer_profile_version WHERE issuer_profile_version_id=?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_db_value_t value;
    cis_status_t status;
    uint64_t number;
    if (out_record != NULL) memset(out_record, 0, sizeof(*out_record));
    if (txn == NULL || !issuer_repository_text_valid(issuer_profile_version_id, 36U) ||
        issuer_profile_version_id.len != 36U || out_record == NULL) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.profile_version_find_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, issuer_profile_version_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        status = CIS_ERR_NOT_FOUND;
        issuer_repository_error(error, status, "issuer.repository.profile_version_not_found");
    }
    if (status == CIS_OK) {
        status = issuer_repository_read_text(stmt, 0U,
            out_record->issuer_profile_version_id, sizeof(out_record->issuer_profile_version_id),
            &out_record->record.issuer_profile_version_id, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 1U,
            out_record->issuer_profile_id, sizeof(out_record->issuer_profile_id),
            &out_record->record.issuer_profile_id, error);
        if (status == CIS_OK) status = issuer_repository_read_u64(stmt, 2U, &number, error);
        if (status == CIS_OK && number <= UINT32_MAX)
            out_record->record.version_no = (uint32_t)number;
        else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 3U,
            out_record->lifecycle_state, sizeof(out_record->lifecycle_state),
            &out_record->record.lifecycle_state, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 4U,
            out_record->signature_algorithm, sizeof(out_record->signature_algorithm),
            &out_record->record.signature_algorithm, error);
        if (status == CIS_OK) status = issuer_repository_read_u64(stmt, 5U,
            &out_record->record.default_validity_seconds, error);
        if (status == CIS_OK) status = issuer_repository_read_u64(stmt, 6U,
            &out_record->record.max_validity_seconds, error);
        if (status == CIS_OK) status = issuer_repository_read_u64(stmt, 7U, &number, error);
        if (status == CIS_OK && number <= UINT32_MAX)
            out_record->record.key_usage_mask = (uint32_t)number;
        else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        if (status == CIS_OK) status = issuer_repository_read_u64(stmt, 8U, &number, error);
        if (status == CIS_OK && number <= UINT32_MAX)
            out_record->record.extended_key_usage_mask = (uint32_t)number;
        else if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 9U,
            out_record->serial_number_strategy, sizeof(out_record->serial_number_strategy),
            &out_record->record.serial_number_strategy, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 10U,
            out_record->subject_policy_json, sizeof(out_record->subject_policy_json),
            &out_record->record.subject_policy_json, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 11U,
            out_record->san_policy_json, sizeof(out_record->san_policy_json),
            &out_record->record.san_policy_json, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 12U,
            out_record->crl_distribution_point_url, sizeof(out_record->crl_distribution_point_url),
            &out_record->record.crl_distribution_point_url, error);
        if (status == CIS_OK) status = issuer_repository_read_text(stmt, 13U,
            out_record->ocsp_responder_url, sizeof(out_record->ocsp_responder_url),
            &out_record->record.ocsp_responder_url, error);
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK && status != CIS_ERR_NOT_FOUND) {
        memset(out_record, 0, sizeof(*out_record));
        if (error != NULL && error->code == CIS_OK)
            issuer_repository_error(error, status, "issuer.repository.profile_version_find_failed");
    }
    return status;
}

/* 原子发布签发配置版本；仅允许已启用配置对象下的 DRAFT 版本。 */
cis_status_t cis_issuer_repository_publish_profile_version(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_error_t *error)
{
    static const char sql[] =
        "UPDATE cis_issuer_profile_version v JOIN cis_issuer_profile p "
        "ON p.issuer_profile_id=v.issuer_profile_id "
        "SET v.lifecycle_state='PUBLISHED',v.published_at=UTC_TIMESTAMP(6) "
        "WHERE v.issuer_profile_version_id=? AND v.lifecycle_state='DRAFT' "
        "AND p.lifecycle_state='ACTIVE'";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL || !issuer_repository_text_valid(issuer_profile_version_id, 36U) ||
        issuer_profile_version_id.len != 36U) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.profile_publish_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, issuer_profile_version_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        status = CIS_ERR_CONFLICT;
        issuer_repository_error(error, status, "issuer.repository.profile_publish_conflict");
    }
    return status;
}

/* 仅绑定已发布配置、ACTIVE 实例及其实际 ACTIVE 签名密钥，防止伪造 KEY-ID。 */
cis_status_t cis_issuer_repository_bind_profile_key(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_str_view_t issuer_instance_id, cis_str_view_t issuer_key_id,
    cis_error_t *error)
{
    static const char sql[] =
        "INSERT INTO cis_issuer_profile_key_binding "
        "(issuer_profile_version_id,issuer_instance_id,issuer_key_id) "
        "SELECT v.issuer_profile_version_id,i.issuer_instance_id,k.key_id "
        "FROM cis_issuer_profile_version v "
        "JOIN cis_issuer_profile p ON p.issuer_profile_id=v.issuer_profile_id "
        "JOIN cis_issuer_instance i ON i.issuer_instance_id=? "
        "JOIN cis_key_object k ON k.key_id=? "
        "WHERE v.issuer_profile_version_id=? AND v.lifecycle_state='PUBLISHED' "
        "AND p.lifecycle_state='ACTIVE' AND i.lifecycle_state='ACTIVE' "
        "AND i.signing_key_id=k.key_id AND k.lifecycle_state='ACTIVE' "
        "AND k.key_usage='SIGN' AND k.storage_kind='SOFTWARE'";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    uint64_t affected = 0U;
    if (txn == NULL ||
        !issuer_repository_text_valid(issuer_profile_version_id, 36U) ||
        issuer_profile_version_id.len != 36U ||
        !issuer_repository_text_valid(issuer_instance_id, 36U) ||
        issuer_instance_id.len != 36U ||
        !issuer_repository_text_valid(issuer_key_id, 36U) ||
        issuer_key_id.len != 36U) {
        issuer_repository_error(error, CIS_ERR_INVALID_ARGUMENT,
                                "issuer.repository.profile_key_binding_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn, (cis_str_view_t){sql, sizeof(sql) - 1U},
                                 &stmt, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 0U, issuer_instance_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 1U, issuer_key_id, error);
    if (status == CIS_OK) status = issuer_repository_bind_text(stmt, 2U, issuer_profile_version_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_rows_affected(stmt, &affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && affected != 1U) {
        status = CIS_ERR_PERMISSION_DENIED;
        issuer_repository_error(error, status, "issuer.repository.profile_key_binding_rejected");
    }
    return status;
}
