/*
 * 中文模块说明：本地管理账号凭据读取和认证失败状态更新。
 * 本模块只提供密码哈希视图给认证模块；密码比较和哈希参数解析不属于 Repository。
 */

#include "certservers/modules/identity/ports/auth_credential.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

/* 设置凭据 Repository 的稳定错误码和消息键。 */
static void credential_error(cis_error_t *error, cis_status_t status,
                             const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 构造无符号整数数据库绑定值。 */
static cis_db_value_t credential_u64(uint64_t number)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = number;
    return value;
}

/* 执行凭据 Repository 自有 SQL 并读取受影响行数。 */
static cis_status_t credential_execute(
    cis_db_txn_t *txn, const char *sql, const cis_db_value_t *values,
    size_t value_count, uint64_t *out_affected, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    size_t index;
    if (out_affected != NULL) *out_affected = 0U;
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, strlen(sql)}, &stmt, error);
    for (index = 0U; status == CIS_OK && index < value_count; ++index)
        status = cis_db_stmt_bind(stmt, index, &values[index], error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK && out_affected != NULL)
        status = cis_db_stmt_rows_affected(stmt, out_affected, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 读取结果列的非负整数，拒绝类型不匹配和负数。 */
static cis_status_t credential_column_u64(
    cis_db_stmt_t *stmt, size_t index, uint64_t *out_value,
    cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) {
        *out_value = value.as.u64;
        return CIS_OK;
    }
    if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0) {
        *out_value = (uint64_t)value.as.i64;
        return CIS_OK;
    }
    credential_error(error, CIS_ERR_INTEGRITY,
                     "auth_credential.invalid_integer");
    return CIS_ERR_INTEGRITY;
}

/* 按登录名读取凭据并锁定主体/账号记录，供认证事务内串行化登录状态变更。 */
cis_status_t cis_auth_credential_repository_find_for_update(
    cis_db_txn_t *txn, cis_str_view_t login_name,
    cis_auth_credential_callback_t callback, void *user_data,
    cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT aa.principal_id,p.enabled,aa.account_status,"
        "aa.failed_login_count,"
        "(aa.locked_until IS NOT NULL AND "
        "aa.locked_until>UTC_TIMESTAMP(6)),aa.password_hash "
        "FROM cis_admin_account aa "
        "JOIN cis_auth_principal p ON p.id=aa.principal_id "
        "WHERE aa.login_name=? FOR UPDATE";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_auth_credential_record_t record;
    cis_db_value_t bind;
    cis_db_value_t hash_value;
    uint64_t principal_enabled = 0U;
    uint64_t account_status = 0U;
    uint64_t failed_count = 0U;
    uint64_t locked_now = 0U;
    cis_status_t status;
    if (txn == NULL || callback == NULL || login_name.data == NULL ||
        login_name.len == 0U || login_name.len > 128U ||
        memchr(login_name.data, '\0', login_name.len) != NULL) {
        credential_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_credential.invalid_find_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    memset(&bind, 0, sizeof(bind));
    bind.type = CIS_DB_VALUE_TEXT;
    bind.as.text = login_name;
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &bind, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched == CIS_DB_FETCH_DONE) {
        credential_error(out_error, CIS_ERR_NOT_FOUND,
                         "auth_credential.account_not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 0U, &record.principal_id, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 1U, &principal_enabled, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 2U, &account_status, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 3U, &failed_count, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 4U, &locked_now, out_error);
    if (status == CIS_OK)
        status = cis_db_stmt_column(stmt, 5U, &hash_value, out_error);
    if (status == CIS_OK &&
        (record.principal_id == 0U || principal_enabled > 1U ||
         account_status < 1U || account_status > 3U ||
         failed_count > UINT32_MAX || locked_now > 1U ||
         hash_value.type != CIS_DB_VALUE_TEXT)) {
        credential_error(out_error, CIS_ERR_INTEGRITY,
                         "auth_credential.invalid_record");
        status = CIS_ERR_INTEGRITY;
    }
    if (status == CIS_OK) {
        record.principal_enabled = (uint8_t)principal_enabled;
        record.account_status = (uint8_t)account_status;
        record.failed_login_count = (uint32_t)failed_count;
        record.locked_now = (uint8_t)locked_now;
        record.password_hash = hash_value.as.text;
        status = callback(&record, user_data, out_error);
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

/* 原子递增失败次数并在达到阈值时设置临时锁定截止时间。 */
cis_status_t cis_auth_credential_repository_record_failure(
    cis_db_txn_t *txn, uint64_t principal_id,
    uint32_t failure_threshold, uint32_t lock_seconds,
    uint32_t *out_failed_count, uint8_t *out_locked,
    cis_error_t *out_error)
{
    static const char update_sql[] =
        "UPDATE cis_admin_account aa "
        "JOIN cis_auth_principal p ON p.id=aa.principal_id "
        "SET aa.account_status=IF(aa.failed_login_count+1>=?,3,aa.account_status),"
        "aa.locked_until=IF(aa.failed_login_count+1>=?,"
        "TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(6)),aa.locked_until),"
        "aa.failed_login_count=aa.failed_login_count+1 "
        "WHERE aa.principal_id=? AND p.enabled=1 "
        "AND (aa.account_status=1 OR (aa.account_status=3 "
        "AND aa.locked_until IS NOT NULL "
        "AND aa.locked_until<=UTC_TIMESTAMP(6)))";
    static const char select_sql[] =
        "SELECT failed_login_count,account_status,"
        "(locked_until IS NOT NULL AND locked_until>UTC_TIMESTAMP(6)) "
        "FROM cis_admin_account WHERE principal_id=?";
    cis_db_value_t values[4];
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    uint64_t affected = 0U;
    uint64_t failed_count = 0U, account_status = 0U, locked = 0U;
    cis_status_t status;
    if (out_failed_count != NULL) *out_failed_count = 0U;
    if (out_locked != NULL) *out_locked = 0U;
    if (txn == NULL || principal_id == 0U || failure_threshold == 0U ||
        lock_seconds == 0U || out_failed_count == NULL || out_locked == NULL) {
        credential_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_credential.invalid_failure_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0] = credential_u64(failure_threshold);
    values[1] = credential_u64(failure_threshold);
    values[2] = credential_u64(lock_seconds);
    values[3] = credential_u64(principal_id);
    status = credential_execute(txn, update_sql, values, 4U,
                                &affected, out_error);
    if (status != CIS_OK) return status;
    if (affected == 0U) {
        credential_error(out_error, CIS_ERR_INVALID_STATE,
                         "auth_credential.failure_update_rejected");
        return CIS_ERR_INVALID_STATE;
    }
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){select_sql, sizeof(select_sql) - 1U},
        &stmt, out_error);
    if (status == CIS_OK) {
        cis_db_value_t id_value = credential_u64(principal_id);
        status = cis_db_stmt_bind(stmt, 0U, &id_value, out_error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        credential_error(out_error, CIS_ERR_NOT_FOUND,
                         "auth_credential.account_not_found");
        status = CIS_ERR_NOT_FOUND;
    }
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 0U, &failed_count, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 1U, &account_status, out_error);
    if (status == CIS_OK)
        status = credential_column_u64(stmt, 2U, &locked, out_error);
    if (status == CIS_OK &&
        (failed_count > UINT32_MAX || account_status < 1U ||
         account_status > 3U || locked > 1U)) {
        credential_error(out_error, CIS_ERR_INTEGRITY,
                         "auth_credential.invalid_failure_state");
        status = CIS_ERR_INTEGRITY;
    }
    if (status == CIS_OK) {
        *out_failed_count = (uint32_t)failed_count;
        *out_locked = (uint8_t)locked;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    /* 达到临时锁定阈值时递增主体授权版本，使已有会话和主体句柄立即失效。 */
    if (status == CIS_OK && locked != 0U) {
        status = credential_execute(txn,
            "UPDATE cis_auth_principal SET authz_version=authz_version+1,"
            "updated_at=UTC_TIMESTAMP(6) WHERE id=?",
            (cis_db_value_t[]){credential_u64(principal_id)}, 1U,
            NULL, out_error);
    }
    return status;
}

/* 成功认证后清零失败次数；仅正常或已到期的临时锁定账号可被恢复。 */
cis_status_t cis_auth_credential_repository_record_success(
    cis_db_txn_t *txn, uint64_t principal_id, cis_error_t *out_error)
{
    static const char sql[] =
        "UPDATE cis_admin_account aa "
        "JOIN cis_auth_principal p ON p.id=aa.principal_id "
        "SET aa.account_status=1,aa.failed_login_count=0,"
        "aa.locked_until=NULL,aa.last_login_at=UTC_TIMESTAMP(6) "
        "WHERE aa.principal_id=? AND p.enabled=1 "
        "AND (aa.account_status=1 OR (aa.account_status=3 "
        "AND aa.locked_until IS NOT NULL "
        "AND aa.locked_until<=UTC_TIMESTAMP(6)))";
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U) {
        credential_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_credential.invalid_success_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = credential_execute(txn, sql,
        (cis_db_value_t[]){credential_u64(principal_id)}, 1U,
        &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        credential_error(out_error, CIS_ERR_INVALID_STATE,
                         "auth_credential.success_update_rejected");
        return CIS_ERR_INVALID_STATE;
    }
    return status;
}


/* 成功认证后升级密码哈希编码；条件更新可防止覆盖并发发生的密码变更。 */
cis_status_t cis_auth_credential_repository_update_password_hash(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_str_view_t old_hash, cis_str_view_t new_hash,
    cis_error_t *out_error)
{
    static const char sql[] =
        "UPDATE cis_admin_account SET password_hash=? "
        "WHERE principal_id=? AND password_hash=?";
    cis_db_value_t values[3];
    uint64_t affected = 0U;
    cis_status_t status;
    if (txn == NULL || principal_id == 0U ||
        old_hash.data == NULL || old_hash.len == 0U || old_hash.len > 512U ||
        new_hash.data == NULL || new_hash.len == 0U || new_hash.len > 512U) {
        credential_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                         "auth_credential.invalid_hash_upgrade_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    values[0].type = CIS_DB_VALUE_TEXT;
    values[0].as.text = new_hash;
    values[1] = credential_u64(principal_id);
    values[2].type = CIS_DB_VALUE_TEXT;
    values[2].as.text = old_hash;
    status = credential_execute(txn, sql, values, 3U, &affected, out_error);
    if (status == CIS_OK && affected == 0U) {
        credential_error(out_error, CIS_ERR_CONFLICT,
                         "auth_credential.hash_upgrade_conflict");
        return CIS_ERR_CONFLICT;
    }
    return status;
}
