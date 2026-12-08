/*
 * 集成测试目的：验证本地管理账号凭据读取、并发安全的失败计数/临时锁定，
 * 锁定期内禁止成功认证状态更新，以及锁定到期后的成功状态清理。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"
#include "certservers/repository/auth_credential.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cis_str_view_t text_view(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

static int report_failure(const char *step, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s\n", step,
            error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none");
    return 1;
}

static cis_status_t execute_delete(cis_db_txn_t *txn, const char *sql,
                                   uint64_t principal_id, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn, text_view(sql), &stmt, error);
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = principal_id;
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &value, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

typedef struct {
    uint8_t expected_status;
    uint32_t expected_failures;
    uint8_t expected_locked;
} credential_expectation_t;

static cis_status_t verify_credential(
    const cis_auth_credential_record_t *record, void *user_data,
    cis_error_t *error)
{
    const credential_expectation_t *expected =
        (const credential_expectation_t *)user_data;
    static const char expected_hash[] = "$test$placeholder-hash";
    if (record->principal_id == 0U || record->principal_enabled != 1U ||
        record->account_status != expected->expected_status ||
        record->failed_login_count != expected->expected_failures ||
        record->locked_now != expected->expected_locked ||
        record->password_hash.len != sizeof(expected_hash) - 1U ||
        memcmp(record->password_hash.data, expected_hash,
               sizeof(expected_hash) - 1U) != 0) {
        if (error != NULL) {
            error->code = CIS_ERR_INTEGRITY;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "test.credential_mismatch");
        }
        return CIS_ERR_INTEGRITY;
    }
    return CIS_OK;
}


/* 验证渐进式哈希升级后，Repository 返回新记录且没有改写登录身份。 */
static cis_status_t verify_upgraded_hash(
    const cis_auth_credential_record_t *record, void *user_data,
    cis_error_t *error)
{
    static const char expected[] = "$test$upgraded-hash";
    (void)user_data;
    if (record->password_hash.len != sizeof(expected) - 1U ||
        memcmp(record->password_hash.data, expected, sizeof(expected) - 1U) != 0) {
        if (error != NULL) {
            error->code = CIS_ERR_INTEGRITY;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "test.upgraded_hash_mismatch");
        }
        return CIS_ERR_INTEGRITY;
    }
    return CIS_OK;
}

int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    cis_db_config_t config;
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_auth_principal_input_t principal_input;
    credential_expectation_t expected;
    cis_error_t error;
    uint64_t principal_id = 0U;
    uint32_t failed_count = 0U;
    uint8_t locked = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("auth credential integration environment is incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = text_view(socket_path);
    config.database = text_view(database);
    config.username = text_view(username);
    config.password = text_view(password);
    config.pool_min = 1U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return report_failure("open database", &error);

    memset(&principal_input, 0, sizeof(principal_input));
    principal_input.type = CIS_AUTH_PRINCIPAL_LOCAL_ADMIN;
    principal_input.identity_namespace = text_view("local");
    principal_input.external_subject_id = text_view("auth-credential-integration");
    principal_input.display_name = text_view("Auth Credential Integration");

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_repository_create_principal(
            txn, &principal_input, &principal_id, &error) != CIS_OK ||
        cis_auth_repository_create_admin_account(
            txn, principal_id, text_view("auth-credential-integration"),
            text_view("$test$placeholder-hash"), &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("create credential fixture", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    expected = (credential_expectation_t){1U, 0U, 0U};
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_find_for_update(
            txn, text_view("auth-credential-integration"),
            verify_credential, &expected, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("read credential", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_record_failure(
            txn, principal_id, 2U, 3600U, &failed_count, &locked, &error) != CIS_OK ||
        failed_count != 1U || locked != 0U ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("record first failure", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_record_failure(
            txn, principal_id, 2U, 3600U, &failed_count, &locked, &error) != CIS_OK ||
        failed_count != 2U || locked != 1U ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("record threshold failure", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    expected = (credential_expectation_t){3U, 2U, 1U};
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_find_for_update(
            txn, text_view("auth-credential-integration"),
            verify_credential, &expected, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("verify locked credential", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        report_failure("begin locked success check", &error);
        goto cleanup;
    }
    if (cis_auth_credential_repository_record_success(
            txn, principal_id, &error) != CIS_ERR_INVALID_STATE) {
        fputs("success update bypassed active temporary lock\n", stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        execute_delete(txn,
            "UPDATE cis_admin_account SET locked_until="
            "UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE principal_id=?",
            principal_id, &error) != CIS_OK ||
        cis_auth_credential_repository_record_success(
            txn, principal_id, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("recover expired temporary lock", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    expected = (credential_expectation_t){1U, 0U, 0U};
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_find_for_update(
            txn, text_view("auth-credential-integration"),
            verify_credential, &expected, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("verify recovered credential", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_update_password_hash(
            txn, principal_id, text_view("$test$placeholder-hash"),
            text_view("$test$upgraded-hash"), &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("upgrade password hash", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_credential_repository_find_for_update(
            txn, text_view("auth-credential-integration"),
            verify_upgraded_hash, NULL, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("verify upgraded password hash", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    result = 0;

cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
        txn = NULL;
    }
    if (principal_id != 0U &&
        cis_db_txn_begin(db, &options, &txn, &error) == CIS_OK) {
        if (execute_delete(txn,
                "DELETE FROM cis_admin_account WHERE principal_id=?",
                principal_id, &error) != CIS_OK ||
            execute_delete(txn,
                "DELETE FROM cis_auth_principal WHERE id=?",
                principal_id, &error) != CIS_OK ||
            cis_db_txn_commit(txn, &error) != CIS_OK) {
            report_failure("cleanup fixture", &error);
            result = 1;
            (void)cis_db_txn_rollback(txn, NULL);
        }
        cis_db_txn_destroy(txn);
        txn = NULL;
    } else if (principal_id != 0U) {
        result = 1;
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        report_failure("close database", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Auth credential repository integration: OK");
    return result;
}
