/*
 * 中文模块说明：本文件提供审计事件只读游标查询，不与追加写入混合。
 * 查询使用固定参数化 SQL、时间与 ID 复合游标，并限制单页最大记录数。
 * 回调收到的字符串视图只在回调期间有效，禁止保存底层指针。
 */

#include "certservers/modules/audit/ports/audit.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

static void query_error(cis_error_t *error, cis_status_t status,
                        const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static cis_status_t bind_scalar(cis_db_stmt_t *stmt, size_t index,
                                cis_db_value_type_t type, uint64_t number,
                                cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    value.type = type;
    if (type == CIS_DB_VALUE_U64) value.as.u64 = number;
    else if (type == CIS_DB_VALUE_TIMESTAMP_UTC_MS)
        value.as.timestamp_utc_ms = (cis_timestamp_t)number;
    return cis_db_stmt_bind(stmt, index, &value, error);
}

static cis_status_t bind_optional_text(cis_db_stmt_t *stmt, size_t index,
                                       cis_str_view_t text,
                                       cis_error_t *error)
{
    cis_db_value_t value;
    memset(&value, 0, sizeof(value));
    if (text.data == NULL) value.type = CIS_DB_VALUE_NULL;
    else {
        value.type = CIS_DB_VALUE_TEXT;
        value.as.text = text;
    }
    return cis_db_stmt_bind(stmt, index, &value, error);
}

static int valid_filter_text(cis_str_view_t value, size_t maximum)
{
    if (value.data == NULL) return value.len == 0U;
    return value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

static cis_status_t bind_filter(cis_db_stmt_t *stmt,
                                const cis_audit_query_filter_t *filter,
                                cis_error_t *error)
{
    size_t i = 0U;
    cis_status_t status;
#define BIND_FLAG(flag) do { status = bind_scalar(stmt, i++, CIS_DB_VALUE_U64, (flag), error); if (status != CIS_OK) return status; } while (0)
#define BIND_U64(value) do { status = bind_scalar(stmt, i++, CIS_DB_VALUE_U64, (value), error); if (status != CIS_OK) return status; } while (0)
#define BIND_TIME(value, present) do { \
    if (present) status = bind_scalar(stmt, i++, CIS_DB_VALUE_TIMESTAMP_UTC_MS, (uint64_t)(value), error); \
    else { cis_db_value_t null_value; memset(&null_value, 0, sizeof(null_value)); null_value.type = CIS_DB_VALUE_NULL; status = cis_db_stmt_bind(stmt, i++, &null_value, error); } \
    if (status != CIS_OK) return status; \
} while (0)
#define BIND_TEXT(value) do { \
    BIND_FLAG((value).data == NULL ? 1U : 0U); \
    status = bind_optional_text(stmt, i++, (value), error); \
    if (status != CIS_OK) return status; \
} while (0)
    BIND_FLAG(filter->from_utc_ms == 0 ? 1U : 0U);
    BIND_TIME(filter->from_utc_ms, filter->from_utc_ms != 0);
    BIND_FLAG(filter->to_utc_ms == 0 ? 1U : 0U);
    BIND_TIME(filter->to_utc_ms, filter->to_utc_ms != 0);
    BIND_FLAG(filter->actor_type == 0 ? 1U : 0U);
    BIND_U64((uint64_t)filter->actor_type);
    BIND_TEXT(filter->actor_id);
    BIND_TEXT(filter->action_code);
    BIND_TEXT(filter->object_type);
    BIND_TEXT(filter->object_id);
    BIND_FLAG(filter->result_code == 0 ? 1U : 0U);
    BIND_U64((uint64_t)filter->result_code);
    BIND_FLAG(filter->before_utc_ms == 0 ? 1U : 0U);
    BIND_TIME(filter->before_utc_ms, filter->before_utc_ms != 0);
    BIND_TIME(filter->before_utc_ms, filter->before_utc_ms != 0);
    BIND_U64(filter->before_event_id);
    BIND_U64((uint64_t)filter->page_size + 1U);
#undef BIND_FLAG
#undef BIND_U64
#undef BIND_TIME
#undef BIND_TEXT
    return CIS_OK;
}

static cis_status_t column_u64(cis_db_stmt_t *stmt, size_t index,
                               uint64_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_U64) *out = value.as.u64;
    else if (value.type == CIS_DB_VALUE_I64 && value.as.i64 >= 0)
        *out = (uint64_t)value.as.i64;
    else return CIS_ERR_INTEGRITY;
    return CIS_OK;
}

static cis_status_t column_text(cis_db_stmt_t *stmt, size_t index,
                                cis_str_view_t *out, cis_error_t *error)
{
    cis_db_value_t value;
    cis_status_t status = cis_db_stmt_column(stmt, index, &value, error);
    if (status != CIS_OK) return status;
    if (value.type == CIS_DB_VALUE_NULL) {
        out->data = NULL;
        out->len = 0U;
    } else if (value.type == CIS_DB_VALUE_TEXT) {
        *out = value.as.text;
    } else return CIS_ERR_INTEGRITY;
    return CIS_OK;
}

cis_status_t cis_audit_query_page(
    cis_db_txn_t *txn, const cis_audit_query_filter_t *filter,
    cis_audit_query_callback_t callback, void *user_data,
    uint8_t *out_has_more, cis_timestamp_t *out_next_utc_ms,
    uint64_t *out_next_event_id, cis_error_t *out_error)
{
    static const char sql[] =
        "SELECT id,CAST(UNIX_TIMESTAMP(occurred_at)*1000 AS UNSIGNED),"
        "actor_type,actor_id,action_code,object_type,object_id,result_code,"
        "source_address,request_id,correlation_id,metadata "
        "FROM cis_audit_event WHERE "
        "(?=1 OR occurred_at>=?) AND (?=1 OR occurred_at<=?) AND "
        "(?=1 OR actor_type=?) AND (?=1 OR actor_id=?) AND "
        "(?=1 OR action_code=?) AND (?=1 OR object_type=?) AND "
        "(?=1 OR object_id=?) AND (?=1 OR result_code=?) AND "
        "(?=1 OR occurred_at<? OR (occurred_at=? AND id<?)) "
        "ORDER BY occurred_at DESC,id DESC LIMIT ?";
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status;
    size_t emitted = 0U;
    uint64_t last_id = 0U;
    cis_timestamp_t last_time = 0;

    if (out_has_more != NULL) *out_has_more = 0U;
    if (out_next_utc_ms != NULL) *out_next_utc_ms = 0;
    if (out_next_event_id != NULL) *out_next_event_id = 0U;
    if (txn == NULL || filter == NULL || callback == NULL ||
        out_has_more == NULL || out_next_utc_ms == NULL ||
        out_next_event_id == NULL || filter->page_size == 0U ||
        filter->page_size > CIS_AUDIT_QUERY_PAGE_MAX ||
        filter->from_utc_ms < 0 || filter->to_utc_ms < 0 ||
        (filter->from_utc_ms != 0 && filter->to_utc_ms != 0 &&
         filter->from_utc_ms > filter->to_utc_ms) ||
        (filter->actor_type != 0 &&
         (filter->actor_type < CIS_AUDIT_ACTOR_USER ||
          filter->actor_type > CIS_AUDIT_ACTOR_INTERNAL_SERVICE)) ||
        (filter->result_code != 0 &&
         (filter->result_code < CIS_AUDIT_RESULT_SUCCESS ||
          filter->result_code > CIS_AUDIT_RESULT_DENIED)) ||
        ((filter->before_utc_ms == 0) != (filter->before_event_id == 0U)) ||
        filter->before_utc_ms < 0 ||
        !valid_filter_text(filter->actor_id, CIS_AUDIT_ACTOR_ID_MAX) ||
        !valid_filter_text(filter->action_code, CIS_AUDIT_ACTION_CODE_MAX) ||
        !valid_filter_text(filter->object_type, CIS_AUDIT_OBJECT_TYPE_MAX) ||
        !valid_filter_text(filter->object_id, CIS_AUDIT_OBJECT_ID_MAX)) {
        query_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                    "audit.invalid_query_filter");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    query_error(out_error, CIS_OK, "ok");
    status = cis_db_stmt_prepare(txn,
        (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
    if (status == CIS_OK) status = bind_filter(stmt, filter, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);

    while (status == CIS_OK) {
        cis_audit_event_t event;
        uint64_t event_id;
        uint64_t occurred;
        uint64_t actor_type;
        uint64_t result_code;

        status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        if (emitted == filter->page_size) {
            *out_has_more = 1U;
            break;
        }
        memset(&event, 0, sizeof(event));
        status = column_u64(stmt, 0U, &event_id, out_error);
        if (status == CIS_OK) status = column_u64(stmt, 1U, &occurred, out_error);
        if (status == CIS_OK) status = column_u64(stmt, 2U, &actor_type, out_error);
        if (status == CIS_OK) status = column_text(stmt, 3U, &event.actor_id, out_error);
        if (status == CIS_OK) status = column_text(stmt, 4U, &event.action_code, out_error);
        if (status == CIS_OK) status = column_text(stmt, 5U, &event.object_type, out_error);
        if (status == CIS_OK) status = column_text(stmt, 6U, &event.object_id, out_error);
        if (status == CIS_OK) status = column_u64(stmt, 7U, &result_code, out_error);
        if (status == CIS_OK) status = column_text(stmt, 8U, &event.source_address, out_error);
        if (status == CIS_OK) status = column_text(stmt, 9U, &event.request_id, out_error);
        if (status == CIS_OK) status = column_text(stmt, 10U, &event.correlation_id, out_error);
        if (status == CIS_OK) status = column_text(stmt, 11U, &event.metadata_json, out_error);
        if (status != CIS_OK) break;
        if (actor_type < CIS_AUDIT_ACTOR_USER ||
            actor_type > CIS_AUDIT_ACTOR_INTERNAL_SERVICE ||
            result_code < CIS_AUDIT_RESULT_SUCCESS ||
            result_code > CIS_AUDIT_RESULT_DENIED || occurred == 0U) {
            status = CIS_ERR_INTEGRITY;
            break;
        }
        event.occurred_at_utc_ms = (cis_timestamp_t)occurred;
        event.actor_type = (cis_audit_actor_type_t)actor_type;
        event.result_code = (cis_audit_result_t)result_code;
        status = callback(event_id, &event, user_data, out_error);
        if (status != CIS_OK) break;
        emitted++;
        last_id = event_id;
        last_time = event.occurred_at_utc_ms;
    }
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && emitted > 0U) {
        *out_next_utc_ms = last_time;
        *out_next_event_id = last_id;
    }
    if (status != CIS_OK && out_error != NULL && out_error->code == CIS_OK)
        query_error(out_error, status, "audit.query_failed");
    return status;
}
