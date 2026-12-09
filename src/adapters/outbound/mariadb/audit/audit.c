/*
 * 中文模块说明：本文件仅负责审计事件的追加持久化和输入契约校验。
 * JSON 校验器用于阻止格式错误或非对象元数据进入审计表；业务字段白名单
 * 仍由调用方负责，不能把任意请求数据直接序列化为 metadata。
 */

#include "certservers/modules/audit/ports/audit.h"
#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const char *data;
    size_t length;
    size_t offset;
    unsigned int depth;
} json_parser_t;

static void audit_error(cis_error_t *error, cis_status_t status,
                        const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static int valid_view(cis_str_view_t value, size_t maximum, int required)
{
    if (value.data == NULL) return !required && value.len == 0U;
    if (value.len == 0U || value.len > maximum) return !required && value.len == 0U;
    return memchr(value.data, '\0', value.len) == NULL;
}

static void json_space(json_parser_t *parser)
{
    while (parser->offset < parser->length) {
        char c = parser->data[parser->offset];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        parser->offset++;
    }
}

static int json_string(json_parser_t *parser)
{
    if (parser->offset >= parser->length ||
        parser->data[parser->offset++] != '"') return 0;
    while (parser->offset < parser->length) {
        unsigned char c = (unsigned char)parser->data[parser->offset++];
        if (c == '"') return 1;
        if (c < 0x20U) return 0;
        if (c == '\\') {
            unsigned int i;
            char escape;
            if (parser->offset >= parser->length) return 0;
            escape = parser->data[parser->offset++];
            if (escape == '"' || escape == '\\' || escape == '/' ||
                escape == 'b' || escape == 'f' || escape == 'n' ||
                escape == 'r' || escape == 't') continue;
            if (escape != 'u' || parser->length - parser->offset < 4U) return 0;
            for (i = 0U; i < 4U; ++i) {
                char h = parser->data[parser->offset++];
                if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                      (h >= 'A' && h <= 'F'))) return 0;
            }
        }
    }
    return 0;
}

static int json_value(json_parser_t *parser);

static int json_number(json_parser_t *parser)
{
    size_t start = parser->offset;
    if (parser->data[parser->offset] == '-') parser->offset++;
    if (parser->offset >= parser->length) return 0;
    if (parser->data[parser->offset] == '0') {
        parser->offset++;
        if (parser->offset < parser->length &&
            parser->data[parser->offset] >= '0' &&
            parser->data[parser->offset] <= '9') return 0;
    } else {
        if (parser->data[parser->offset] < '1' ||
            parser->data[parser->offset] > '9') return 0;
        while (parser->offset < parser->length &&
               parser->data[parser->offset] >= '0' &&
               parser->data[parser->offset] <= '9') parser->offset++;
    }
    if (parser->offset < parser->length && parser->data[parser->offset] == '.') {
        parser->offset++;
        if (parser->offset >= parser->length ||
            parser->data[parser->offset] < '0' ||
            parser->data[parser->offset] > '9') return 0;
        while (parser->offset < parser->length &&
               parser->data[parser->offset] >= '0' &&
               parser->data[parser->offset] <= '9') parser->offset++;
    }
    if (parser->offset < parser->length &&
        (parser->data[parser->offset] == 'e' ||
         parser->data[parser->offset] == 'E')) {
        parser->offset++;
        if (parser->offset < parser->length &&
            (parser->data[parser->offset] == '+' ||
             parser->data[parser->offset] == '-')) parser->offset++;
        if (parser->offset >= parser->length ||
            parser->data[parser->offset] < '0' ||
            parser->data[parser->offset] > '9') return 0;
        while (parser->offset < parser->length &&
               parser->data[parser->offset] >= '0' &&
               parser->data[parser->offset] <= '9') parser->offset++;
    }
    return parser->offset > start;
}

static int json_container(json_parser_t *parser, char open, char close)
{
    parser->offset++;
    parser->depth++;
    if (parser->depth > 32U) return 0;
    json_space(parser);
    if (parser->offset < parser->length &&
        parser->data[parser->offset] == close) {
        parser->offset++;
        parser->depth--;
        return 1;
    }
    for (;;) {
        if (open == '{') {
            if (!json_string(parser)) return 0;
            json_space(parser);
            if (parser->offset >= parser->length ||
                parser->data[parser->offset++] != ':') return 0;
            json_space(parser);
        }
        if (!json_value(parser)) return 0;
        json_space(parser);
        if (parser->offset >= parser->length) return 0;
        if (parser->data[parser->offset] == close) {
            parser->offset++;
            parser->depth--;
            return 1;
        }
        if (parser->data[parser->offset++] != ',') return 0;
        json_space(parser);
    }
}

static int json_value(json_parser_t *parser)
{
    if (parser->offset >= parser->length) return 0;
    switch (parser->data[parser->offset]) {
    case '"': return json_string(parser);
    case '{': return json_container(parser, '{', '}');
    case '[': return json_container(parser, '[', ']');
    case 't':
        if (parser->length - parser->offset < 4U ||
            memcmp(parser->data + parser->offset, "true", 4U) != 0) return 0;
        parser->offset += 4U; return 1;
    case 'f':
        if (parser->length - parser->offset < 5U ||
            memcmp(parser->data + parser->offset, "false", 5U) != 0) return 0;
        parser->offset += 5U; return 1;
    case 'n':
        if (parser->length - parser->offset < 4U ||
            memcmp(parser->data + parser->offset, "null", 4U) != 0) return 0;
        parser->offset += 4U; return 1;
    default:
        return json_number(parser);
    }
}

static int valid_metadata(cis_str_view_t metadata)
{
    json_parser_t parser;
    if (metadata.data == NULL) return metadata.len == 0U;
    if (metadata.len == 0U || metadata.len > CIS_AUDIT_METADATA_MAX ||
        memchr(metadata.data, '\0', metadata.len) != NULL) return 0;
    parser.data = metadata.data;
    parser.length = metadata.len;
    parser.offset = 0U;
    parser.depth = 0U;
    json_space(&parser);
    if (parser.offset >= parser.length ||
        parser.data[parser.offset] != '{' ||
        !json_container(&parser, '{', '}')) return 0;
    json_space(&parser);
    return parser.offset == parser.length;
}

static cis_status_t bind_value(cis_db_stmt_t *stmt, size_t index,
                               cis_db_value_type_t type, const void *value,
                               cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = type;
    if (type == CIS_DB_VALUE_TEXT) parameter.as.text = *(const cis_str_view_t *)value;
    else if (type == CIS_DB_VALUE_TIMESTAMP_UTC_MS)
        parameter.as.timestamp_utc_ms = *(const cis_timestamp_t *)value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

static cis_status_t bind_optional_text(cis_db_stmt_t *stmt, size_t index,
                                       cis_str_view_t value,
                                       cis_error_t *error)
{
    if (value.data == NULL) {
        cis_db_value_t parameter;
        memset(&parameter, 0, sizeof(parameter));
        parameter.type = CIS_DB_VALUE_NULL;
        return cis_db_stmt_bind(stmt, index, &parameter, error);
    }
    return bind_value(stmt, index, CIS_DB_VALUE_TEXT, &value, error);
}

cis_status_t cis_audit_append_event(
    cis_db_txn_t *txn, const cis_audit_event_t *event,
    uint64_t *out_event_id, cis_error_t *out_error)
{
    static const char sql[] =
        "INSERT INTO cis_audit_event "
        "(occurred_at,actor_type,actor_id,action_code,object_type,object_id,"
        "result_code,source_address,request_id,correlation_id,metadata) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)";
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;

    if (out_event_id != NULL) *out_event_id = 0U;
    if (txn == NULL || event == NULL || out_event_id == NULL ||
        event->occurred_at_utc_ms <= 0 ||
        event->actor_type < CIS_AUDIT_ACTOR_USER ||
        event->actor_type > CIS_AUDIT_ACTOR_INTERNAL_SERVICE ||
        event->result_code < CIS_AUDIT_RESULT_SUCCESS ||
        event->result_code > CIS_AUDIT_RESULT_DENIED ||
        !valid_view(event->actor_id, CIS_AUDIT_ACTOR_ID_MAX, 1) ||
        !valid_view(event->action_code, CIS_AUDIT_ACTION_CODE_MAX, 1) ||
        !valid_view(event->object_type, CIS_AUDIT_OBJECT_TYPE_MAX, 1) ||
        !valid_view(event->object_id, CIS_AUDIT_OBJECT_ID_MAX, 0) ||
        !valid_view(event->source_address, CIS_AUDIT_SOURCE_ADDRESS_MAX, 0) ||
        !valid_view(event->request_id, CIS_AUDIT_REQUEST_ID_MAX, 0) ||
        !valid_view(event->correlation_id, CIS_AUDIT_CORRELATION_ID_MAX, 0) ||
        !valid_metadata(event->metadata_json)) {
        audit_error(out_error, CIS_ERR_INVALID_ARGUMENT, "audit.invalid_event");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    {
        cis_str_view_t actor = event->actor_id;
        cis_str_view_t action = event->action_code;
        cis_str_view_t object_type = event->object_type;
        cis_str_view_t object_id = event->object_id;
        cis_str_view_t source = event->source_address;
        cis_str_view_t request = event->request_id;
        cis_str_view_t correlation = event->correlation_id;
        cis_str_view_t metadata = event->metadata_json;
        cis_timestamp_t occurred = event->occurred_at_utc_ms;
        cis_db_value_t scalar;
        size_t i;

        status = cis_db_stmt_prepare(txn,
            (cis_str_view_t){sql, sizeof(sql) - 1U}, &stmt, out_error);
        if (status != CIS_OK) return status;
        status = bind_value(stmt, 0U, CIS_DB_VALUE_TIMESTAMP_UTC_MS,
                            &occurred, out_error);
        memset(&scalar, 0, sizeof(scalar));
        scalar.type = CIS_DB_VALUE_U64;
        scalar.as.u64 = (uint64_t)event->actor_type;
        if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 1U, &scalar, out_error);
        if (status == CIS_OK) status = bind_value(stmt, 2U, CIS_DB_VALUE_TEXT, &actor, out_error);
        if (status == CIS_OK) status = bind_value(stmt, 3U, CIS_DB_VALUE_TEXT, &action, out_error);
        if (status == CIS_OK) status = bind_value(stmt, 4U, CIS_DB_VALUE_TEXT, &object_type, out_error);
        if (status == CIS_OK) status = bind_optional_text(stmt, 5U, object_id, out_error);
        scalar.as.u64 = (uint64_t)event->result_code;
        if (status == CIS_OK) status = cis_db_stmt_bind(stmt, 6U, &scalar, out_error);
        if (status == CIS_OK) status = bind_optional_text(stmt, 7U, source, out_error);
        if (status == CIS_OK) status = bind_optional_text(stmt, 8U, request, out_error);
        if (status == CIS_OK) status = bind_optional_text(stmt, 9U, correlation, out_error);
        if (status == CIS_OK) status = bind_optional_text(stmt, 10U, metadata, out_error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
        if (status == CIS_OK) status = cis_db_stmt_last_insert_id(stmt, out_event_id, out_error);
        cis_db_stmt_destroy(stmt);
        (void)i;
    }
    if (status != CIS_OK) return status;
    if (*out_event_id == 0U) {
        audit_error(out_error, CIS_ERR_INTEGRITY, "audit.insert_id_missing");
        return CIS_ERR_INTEGRITY;
    }
    audit_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}
