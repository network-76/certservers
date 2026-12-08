/*
 * 集成测试目的：验证审计事件只能追加、由调用方事务控制提交/回滚，
 * 并拒绝格式错误的 metadata JSON。测试使用迁移集成测试创建的审计表。
 */
#define _POSIX_C_SOURCE 200809L

#include "certservers/db/db.h"
#include "certservers/db/statement.h"
#include "certservers/repository/audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cis_str_view_t view_of(const char *value)
{
    cis_str_view_t view = {value, strlen(value)};
    return view;
}

static int fail(const char *where, const cis_error_t *error)
{
    fprintf(stderr, "%s failed: status=%d key=%s detail=%u\n",
            where, error != NULL ? (int)error->code : -1,
            error != NULL ? error->message_key : "none",
            error != NULL ? error->detail_code : 0U);
    return 1;
}

typedef struct {
    size_t count;
    uint64_t last_id;
} query_capture_t;

static cis_status_t capture_query_event(uint64_t event_id,
                                        const cis_audit_event_t *event,
                                        void *user_data,
                                        cis_error_t *error)
{
    query_capture_t *capture = (query_capture_t *)user_data;
    (void)error;
    if (event == NULL || event->actor_id.data == NULL ||
        event->actor_id.len != strlen("integration-test-user") ||
        memcmp(event->actor_id.data, "integration-test-user",
               event->actor_id.len) != 0 ||
        event->action_code.data == NULL ||
        event->action_code.len != strlen("audit.query.integration") ||
        memcmp(event->action_code.data, "audit.query.integration",
               event->action_code.len) != 0)
        return CIS_ERR_INTEGRITY;
    capture->count++;
    capture->last_id = event_id;
    return CIS_OK;
}

static cis_status_t count_event(cis_db_txn_t *txn, uint64_t id,
                                uint64_t *out_count, cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_value_t parameter;
    cis_db_fetch_result_t fetched;
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_prepare(txn,
        view_of("SELECT COUNT(*) FROM cis_audit_event WHERE id=?"),
        &stmt, error);
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = id;
    if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 0U, &parameter, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) status = CIS_ERR_INTEGRITY;
    if (status == CIS_OK) status = cis_db_stmt_column(stmt, 0U, &value, error);
    if (status == CIS_OK) {
        if (value.type == CIS_DB_VALUE_U64) *out_count = value.as.u64;
        else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
            *out_count = (uint64_t)value.as.i64;
        else status = CIS_ERR_INTEGRITY;
    }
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
    cis_db_txn_options_t read_options = {1U, CIS_DB_ISOLATION_DEFAULT};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_error_t error;
    cis_audit_event_t event;
    uint64_t committed_id = 0U;
    uint64_t rolled_back_id = 0U;
    uint64_t second_query_id = 0U;
    uint64_t cursor_id = 0U;
    cis_timestamp_t cursor_time = 0;
    uint8_t has_more = 0U;
    cis_audit_query_filter_t query;
    query_capture_t capture;
    uint64_t count = 0U;
    int result = 1;

    if (socket_path == NULL || database == NULL ||
        username == NULL || password == NULL) {
        fputs("audit integration environment is incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;

    if (cis_db_open(&config, &db, &error) != CIS_OK) return fail("open", &error);
    memset(&event, 0, sizeof(event));
    event.occurred_at_utc_ms = 1796745600000LL;
    event.actor_type = CIS_AUDIT_ACTOR_USER;
    event.actor_id = view_of("integration-test-user");
    event.action_code = view_of("directory.source.update");
    event.object_type = view_of("directory_source");
    event.object_id = view_of("source-42");
    event.result_code = CIS_AUDIT_RESULT_SUCCESS;
    event.source_address = view_of("192.0.2.10");
    event.request_id = view_of("request-audit-001");
    event.correlation_id = view_of("correlation-audit-001");
    event.metadata_json = view_of("{\"enabled\":true,\"changed_fields\":[\"display_name\"]}");

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fail("begin committed event", &error);
        goto cleanup;
    }
    if (cis_audit_append_event(txn, &event, &committed_id, &error) != CIS_OK ||
        committed_id == 0U) {
        fail("append committed event", &error);
        goto cleanup;
    }
    if (cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("commit event", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    /* 插入两条同时间、同筛选条件记录，验证复合游标稳定翻页。 */
    event.action_code = view_of("audit.query.integration");
    event.object_id = view_of("source-query-1");
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK ||
        cis_audit_append_event(txn, &event, &committed_id, &error) != CIS_OK) {
        fail("append first query fixture", &error);
        goto cleanup;
    }
    event.object_id = view_of("source-query-2");
    if (cis_audit_append_event(txn, &event, &second_query_id, &error) != CIS_OK ||
        cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("append second query fixture", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    memset(&query, 0, sizeof(query));
    query.actor_id = view_of("integration-test-user");
    query.action_code = view_of("audit.query.integration");
    query.page_size = 1U;
    memset(&capture, 0, sizeof(capture));
    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK ||
        cis_audit_query_page(txn, &query, capture_query_event, &capture,
            &has_more, &cursor_time, &cursor_id, &error) != CIS_OK ||
        capture.count != 1U || has_more != 1U || cursor_id == 0U ||
        cursor_time == 0) {
        fail("first audit query page", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    query.before_utc_ms = cursor_time;
    query.before_event_id = cursor_id;
    memset(&capture, 0, sizeof(capture));
    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK ||
        cis_audit_query_page(txn, &query, capture_query_event, &capture,
            &has_more, &cursor_time, &cursor_id, &error) != CIS_OK ||
        capture.count != 1U || has_more != 0U) {
        fail("second audit query page", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fail("begin rollback event", &error);
        goto cleanup;
    }
    event.action_code = view_of("directory.source.delete");
    if (cis_audit_append_event(txn, &event, &rolled_back_id, &error) != CIS_OK ||
        rolled_back_id == 0U) {
        fail("append rollback event", &error);
        goto cleanup;
    }
    if (cis_db_txn_rollback(txn, &error) != CIS_OK) {
        fail("rollback event", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fail("begin verification", &error);
        goto cleanup;
    }
    if (count_event(txn, committed_id, &count, &error) != CIS_OK || count != 1U) {
        fail("committed event visibility", &error);
        goto cleanup;
    }
    if (count_event(txn, rolled_back_id, &count, &error) != CIS_OK || count != 0U) {
        fail("rolled back event absence", &error);
        goto cleanup;
    }
    cis_db_stmt_destroy(NULL);
    if (cis_db_txn_commit(txn, &error) != CIS_OK) {
        fail("commit verification", &error);
        goto cleanup;
    }
    cis_db_txn_destroy(txn);
    txn = NULL;

    event.metadata_json = view_of("{\"bad\":]");
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fail("begin invalid event", &error);
        goto cleanup;
    }
    if (cis_audit_append_event(txn, &event, &rolled_back_id, &error) !=
        CIS_ERR_INVALID_ARGUMENT) {
        fputs("invalid metadata JSON was accepted\n", stderr);
        goto cleanup;
    }
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    txn = NULL;
    result = 0;

cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) {
        if (result == 0) fail("close", &error);
        result = 1;
    }
    cis_db_destroy(db);
    if (result == 0) puts("Audit repository integration: OK");
    return result;
}
