/*
 * 集成测试目的：验证会话摘要持久化、有效会话查找、活动续期、单会话撤销
 * 和主体级批量撤销；测试使用固定随机样例字节，不将其用于生产认证。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/auth.h"
#include "certservers/repository/auth_session.h"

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
    cis_status_t status = cis_db_stmt_prepare(
        txn, text_view(sql), &stmt, error);
    memset(&value, 0, sizeof(value));
    value.type = CIS_DB_VALUE_U64;
    value.as.u64 = principal_id;
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &value, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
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
    cis_auth_session_record_t record;
    cis_error_t error;
    uint8_t token_hash_a[CIS_AUTH_SESSION_TOKEN_HASH_SIZE];
    uint8_t token_hash_b[CIS_AUTH_SESSION_TOKEN_HASH_SIZE];
    cis_bytes_view_t hash_a = {token_hash_a, sizeof(token_hash_a)};
    cis_bytes_view_t hash_b = {token_hash_b, sizeof(token_hash_b)};
    uint64_t principal_id = 0U;
    uint64_t session_id = 0U;
    uint64_t revoked_count = 0U;
    size_t index;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("auth session integration environment is incomplete\n", stderr);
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
    for (index = 0U; index < sizeof(token_hash_a); ++index) {
        token_hash_a[index] = (uint8_t)(index + 1U);
        token_hash_b[index] = (uint8_t)(255U - index);
    }
    if (cis_db_open(&config, &db, &error) != CIS_OK)
        return report_failure("open database", &error);

    memset(&principal_input, 0, sizeof(principal_input));
    principal_input.type = CIS_AUTH_PRINCIPAL_LOCAL_ADMIN;
    principal_input.identity_namespace = text_view("local");
    principal_input.external_subject_id = text_view("auth-session-integration");
    principal_input.display_name = text_view("Auth Session Integration");

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_repository_create_principal(
            txn, &principal_input, &principal_id, &error) != CIS_OK ||
        cis_auth_session_repository_create(
            txn, hash_a, principal_id, 1U, 1U, 60U, 3600U,
            text_view("integration-test"), &session_id, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("create principal and session", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_session_repository_find_active(
            txn, hash_a, &record, &error) != CIS_OK ||
        record.id != session_id || record.principal_id != principal_id ||
        record.authz_version != 1U || record.authn_method != 1U ||
        cis_auth_session_repository_touch(txn, hash_a, 60U, &error) != CIS_OK ||
        cis_auth_session_repository_revoke(txn, hash_a, 1U, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("find touch and revoke session", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        report_failure("begin revoked lookup", &error);
        goto cleanup;
    }
    if (cis_auth_session_repository_find_active(
            txn, hash_a, &record, &error) != CIS_ERR_NOT_FOUND) {
        fputs("revoked session was returned as active\n", stderr);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_session_repository_create(
            txn, hash_b, principal_id, 1U, 2U, 60U, 3600U,
            (cis_str_view_t){NULL, 0U}, &session_id, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("create second session", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_auth_session_repository_revoke_principal(
            txn, principal_id, 2U, &revoked_count, &error) != CIS_OK ||
        revoked_count != 1U || cis_db_txn_commit(txn, &error) != CIS_OK) {
        report_failure("revoke principal sessions", &error);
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
                "DELETE FROM cis_auth_session WHERE principal_id=?",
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
    if (result == 0) puts("Auth session repository integration: OK");
    return result;
}
