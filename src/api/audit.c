#define _POSIX_C_SOURCE 200809L
/*
 * 中文模块说明：审计查询 HTTP 适配层。
 * 不访问数据库、不自行判断角色；使用请求级主体句柄调用审计查询应用服务。
 */
#include "certservers/api/audit.h"
#include "certservers/auth/principal.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define AUDIT_QUERY_TEXT_MAX 256U
#define AUDIT_QUERY_DEFAULT_PAGE 50U
#define AUDIT_QUERY_OUTPUT_MAX CIS_HTTP_RESPONSE_BODY_MAX

typedef struct {
    char decoded[1024];
    size_t used;
} audit_query_value_t;

typedef struct {
    char *buffer;
    size_t capacity;
    size_t used;
} audit_json_writer_t;

/* 设置稳定格式的 JSON 错误响应。 */
static void audit_http_error(cis_http_response_t *response, unsigned int status,
                             const char *code)
{
    int length;
    response->status_code = status;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    length = snprintf(response->body, sizeof(response->body),
                      "{\"error\":{\"code\":\"%s\"}}", code);
    response->body_length = length > 0 && (size_t)length < sizeof(response->body)
        ? (size_t)length : 0U;
}

/* 从请求头中读取唯一 Cookie，并提取指定名称的值。 */
static int audit_cookie(const cis_http_request_t *request, const char *wanted,
                        const char **value, size_t *length)
{
    const char *header = NULL;
    size_t i, count = 0U, matches = 0U, wanted_len = strlen(wanted);
    *value = NULL;
    *length = 0U;
    for (i = 0U; i < request->header_count; ++i) {
        if (strcasecmp(request->headers[i].name, "Cookie") == 0) {
            header = request->headers[i].value;
            ++count;
        }
    }
    if (count > 1U) return 0;
    if (header == NULL) return 1;
    while (*header != '\0') {
        const char *name, *start;
        size_t name_len, value_len;
        while (*header == ' ' || *header == '\t' || *header == ';') ++header;
        if (*header == '\0') break;
        name = header;
        while (*header != '\0' && *header != '=' && *header != ';') ++header;
        if (*header != '=') return 0;
        name_len = (size_t)(header - name);
        start = ++header;
        while (*header != '\0' && *header != ';') ++header;
        value_len = (size_t)(header - start);
        while (value_len > 0U && (start[value_len - 1U] == ' ' ||
               start[value_len - 1U] == '\t')) --value_len;
        if (name_len == wanted_len && memcmp(name, wanted, wanted_len) == 0) {
            ++matches;
            *value = start;
            *length = value_len;
        }
        if (*header == ';') ++header;
    }
    return matches <= 1U;
}

/* 将 URL 查询参数中的百分号编码解码为字节；拒绝非法编码和 NUL。 */
static int audit_url_decode(const char *source, size_t length,
                            char *destination, size_t capacity, size_t *used)
{
    size_t i = 0U, out = 0U;
    while (i < length) {
        unsigned char ch = (unsigned char)source[i++];
        if (ch == '+') ch = ' ';
        else if (ch == '%') {
            int high, low;
            unsigned char a, b;
            if (i + 1U >= length) return 0;
            a = (unsigned char)source[i++];
            b = (unsigned char)source[i++];
            high = isdigit(a) ? a - '0' :
                (tolower(a) >= 'a' && tolower(a) <= 'f' ? tolower(a) - 'a' + 10 : -1);
            low = isdigit(b) ? b - '0' :
                (tolower(b) >= 'a' && tolower(b) <= 'f' ? tolower(b) - 'a' + 10 : -1);
            if (high < 0 || low < 0) return 0;
            ch = (unsigned char)((high << 4) | low);
        }
        if (ch == 0U || ch < 0x20U || ch == 0x7fU || out + 1U >= capacity)
            return 0;
        destination[out++] = (char)ch;
    }
    destination[out] = '\0';
    *used = out;
    return 1;
}

/* 解析无符号十进制整数，拒绝空值、符号、溢出和尾随字符。 */
static int audit_parse_u64(const char *value, uint64_t maximum, uint64_t *out)
{
    char *end = NULL;
    unsigned long long parsed;
    if (value == NULL || *value == '\0' || *value == '-' || *value == '+')
        return 0;
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed > maximum)
        return 0;
    *out = (uint64_t)parsed;
    return 1;
}

/* 将查询字符串映射到审计过滤器；未知、重复和格式错误参数全部拒绝。 */
static int audit_parse_query(const char *target, cis_audit_query_filter_t *filter,
                             char values[4][AUDIT_QUERY_TEXT_MAX])
{
    const char *query = strchr(target, '?');
    unsigned int seen = 0U;
    if (query == NULL) return 1;
    ++query;
    if (*query == '\0') return 0;
    while (*query != '\0') {
        const char *amp = strchr(query, '&');
        const char *equal;
        size_t pair_len = amp != NULL ? (size_t)(amp - query) : strlen(query);
        char key[32], val[1024];
        size_t key_len, raw_key_len, raw_value_len, val_len;
        unsigned int bit = 0U;
        uint64_t number;
        equal = memchr(query, '=', pair_len);
        if (equal == NULL || equal == query || equal == query + pair_len - 1U)
            return 0;
        raw_key_len = (size_t)(equal - query);
        raw_value_len = pair_len - raw_key_len - 1U;
        key_len = raw_key_len;
        if (raw_key_len >= sizeof(key) ||
            !audit_url_decode(query, raw_key_len, key, sizeof(key), &key_len) ||
            !audit_url_decode(equal + 1, raw_value_len,
                              val, sizeof(val), &val_len))
            return 0;
        if (strcmp(key, "page_size") == 0) bit = 1U;
        else if (strcmp(key, "from_utc_ms") == 0) bit = 2U;
        else if (strcmp(key, "to_utc_ms") == 0) bit = 4U;
        else if (strcmp(key, "actor_type") == 0) bit = 8U;
        else if (strcmp(key, "actor_id") == 0) bit = 16U;
        else if (strcmp(key, "action_code") == 0) bit = 32U;
        else if (strcmp(key, "object_type") == 0) bit = 64U;
        else if (strcmp(key, "object_id") == 0) bit = 128U;
        else if (strcmp(key, "result_code") == 0) bit = 256U;
        else if (strcmp(key, "before_utc_ms") == 0) bit = 512U;
        else if (strcmp(key, "before_event_id") == 0) bit = 1024U;
        else return 0;
        if ((seen & bit) != 0U) return 0;
        seen |= bit;
        if (bit == 1U) {
            if (!audit_parse_u64(val, CIS_AUDIT_QUERY_PAGE_MAX, &number) || number == 0U) return 0;
            filter->page_size = (size_t)number;
        } else if (bit == 2U || bit == 4U || bit == 512U || bit == 1024U) {
            if (!audit_parse_u64(val, INT64_MAX, &number)) return 0;
            if (bit == 2U) filter->from_utc_ms = (cis_timestamp_t)number;
            if (bit == 4U) filter->to_utc_ms = (cis_timestamp_t)number;
            if (bit == 512U) filter->before_utc_ms = (cis_timestamp_t)number;
            if (bit == 1024U) filter->before_event_id = number;
        } else if (bit == 8U || bit == 256U) {
            if (!audit_parse_u64(val, 3U, &number) || number == 0U) return 0;
            if (bit == 8U) filter->actor_type = (cis_audit_actor_type_t)number;
            else filter->result_code = (cis_audit_result_t)number;
        } else {
            size_t slot = bit == 16U ? 0U : bit == 32U ? 1U : bit == 64U ? 2U : 3U;
            if (val_len == 0U || val_len >= AUDIT_QUERY_TEXT_MAX) return 0;
            memcpy(values[slot], val, val_len + 1U);
            if (bit == 16U) filter->actor_id = (cis_str_view_t){values[slot], val_len};
            if (bit == 32U) filter->action_code = (cis_str_view_t){values[slot], val_len};
            if (bit == 64U) filter->object_type = (cis_str_view_t){values[slot], val_len};
            if (bit == 128U) filter->object_id = (cis_str_view_t){values[slot], val_len};
        }
        if (amp == NULL) break;
        query = amp + 1;
        if (*query == '\0') return 0;
    }
    return ((seen & 512U) == 0U) == ((seen & 1024U) == 0U) &&
        (filter->from_utc_ms == 0 || filter->to_utc_ms == 0 ||
         filter->from_utc_ms <= filter->to_utc_ms);
}

/* 向有界 JSON 缓冲区追加字节；容量不足时不写入部分内容。 */
static int audit_json_append(audit_json_writer_t *writer, const char *data,
                             size_t length)
{
    if (length > writer->capacity - writer->used) return 0;
    memcpy(writer->buffer + writer->used, data, length);
    writer->used += length;
    return 1;
}

/* 将字符串视图安全编码为 JSON 字符串，控制字符使用 Unicode 转义。 */
static int audit_json_string(audit_json_writer_t *writer, const char *value)
{
    const unsigned char *p = (const unsigned char *)value;
    if (!audit_json_append(writer, "\"", 1U)) return 0;
    while (*p != 0U) {
        char escaped[7];
        size_t length = 1U;
        if (*p == '"' || *p == '\\') {
            escaped[0] = '\\'; escaped[1] = (char)*p; length = 2U;
        } else if (*p < 0x20U) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned int)*p);
            length = 6U;
        } else escaped[0] = (char)*p;
        if (!audit_json_append(writer, escaped, length)) return 0;
        ++p;
    }
    return audit_json_append(writer, "\"", 1U);
}

/* 将单条审计记录序列化为不暴露内部数据库字段的 JSON DTO。 */
static int audit_json_item(audit_json_writer_t *writer,
                           const cis_audit_query_item_t *item)
{
    char number[64];
    int n;
    n = snprintf(number, sizeof(number),
        "{\"event_id\":%" PRIu64 ",\"occurred_at_utc_ms\":%" PRId64
        ",\"actor_type\":%d,\"actor_id\":",
        item->event_id, (int64_t)item->occurred_at_utc_ms,
        (int)item->actor_type);
    if (n < 0 || (size_t)n >= sizeof(number) ||
        !audit_json_append(writer, number, (size_t)n) ||
        !audit_json_string(writer, item->actor_id) ||
        !audit_json_append(writer, ",\"action_code\":", sizeof(",\"action_code\":") - 1U) ||
        !audit_json_string(writer, item->action_code) ||
        !audit_json_append(writer, ",\"object_type\":", sizeof(",\"object_type\":") - 1U) ||
        !audit_json_string(writer, item->object_type) ||
        !audit_json_append(writer, ",\"object_id\":", sizeof(",\"object_id\":") - 1U) ||
        !audit_json_string(writer, item->object_id))
        return 0;
    n = snprintf(number, sizeof(number), ",\"result_code\":%d,\"source_address\":",
                 (int)item->result_code);
    if (n < 0 || (size_t)n >= sizeof(number) ||
        !audit_json_append(writer, number, (size_t)n) ||
        !audit_json_string(writer, item->source_address) ||
        !audit_json_append(writer, ",\"request_id\":", sizeof(",\"request_id\":") - 1U) ||
        !audit_json_string(writer, item->request_id) ||
        !audit_json_append(writer, ",\"correlation_id\":", sizeof(",\"correlation_id\":") - 1U) ||
        !audit_json_string(writer, item->correlation_id) ||
        !audit_json_append(writer, ",\"metadata\":", sizeof(",\"metadata\":") - 1U))
        return 0;
    if (item->metadata_json != NULL) {
        if (!audit_json_append(writer, item->metadata_json, item->metadata_length))
            return 0;
    } else if (!audit_json_append(writer, "null", 4U)) return 0;
    return audit_json_append(writer, "}", 1U);
}

/* 将审计查询结果序列化为分页响应，游标仅在 has_more 时返回。 */
static int audit_json_result(cis_http_response_t *response,
                             const cis_audit_query_result_t *result)
{
    audit_json_writer_t writer = {response->body, sizeof(response->body), 0U};
    char tail[160];
    int n;
    size_t i;
    if (!audit_json_append(&writer, "{\"data\":{\"items\":[", sizeof("{\"data\":{\"items\":[") - 1U)) return 0;
    for (i = 0U; i < result->count; ++i) {
        if (i > 0U && !audit_json_append(&writer, ",", 1U)) return 0;
        if (!audit_json_item(&writer, &result->items[i])) return 0;
    }
    n = snprintf(tail, sizeof(tail),
        "],\"has_more\":%s,\"next_cursor\":",
        result->has_more ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof(tail) ||
        !audit_json_append(&writer, tail, (size_t)n)) return 0;
    if (result->has_more) {
        n = snprintf(tail, sizeof(tail), "{\"before_utc_ms\":%" PRId64
                     ",\"before_event_id\":%" PRIu64 "}",
                     (int64_t)result->next_utc_ms, result->next_event_id);
        if (n < 0 || (size_t)n >= sizeof(tail) ||
            !audit_json_append(&writer, tail, (size_t)n)) return 0;
    } else if (!audit_json_append(&writer, "null", 4U)) return 0;
    if (!audit_json_append(&writer, "}}", 2U)) return 0;
    response->body_length = writer.used;
    return 1;
}

/* 校验 Nginx 传入的单一客户端 IP；Unix Socket 对端本身不是浏览器地址。 */
static int audit_client_address(const cis_http_request_t *request,
                                char output[CIS_AUDIT_SOURCE_ADDRESS_MAX + 1U],
                                cis_str_view_t *view)
{
    const char *value = NULL;
    size_t i, count = 0U, length;
    unsigned char address[16];
    for (i = 0U; i < request->header_count; ++i) {
        if (strcasecmp(request->headers[i].name, "X-Real-IP") == 0) {
            value = request->headers[i].value;
            ++count;
        }
    }
    *view = (cis_str_view_t){NULL, 0U};
    if (count == 0U) return 1;
    if (count != 1U || value == NULL) return 0;
    length = strlen(value);
    if (length == 0U || length > CIS_AUDIT_SOURCE_ADDRESS_MAX) return 0;
    if (inet_pton(AF_INET, value, address) != 1 &&
        inet_pton(AF_INET6, value, address) != 1) return 0;
    memcpy(output, value, length + 1U);
    *view = (cis_str_view_t){output, length};
    return 1;
}

/* 处理 GET 审计事件：先认证请求，再由应用服务统一授权并查询。 */
static cis_status_t audit_events(const cis_http_request_t *request,
                                 cis_http_response_t *response,
                                 cis_runtime_authentication_t *runtime)
{
    const char *token = NULL;
    size_t token_length = 0U;
    cis_auth_principal_t *principal = NULL;
    cis_audit_query_filter_t filter = {0};
    cis_audit_query_context_t context = {0};
    cis_audit_query_result_t result = {0};
    cis_error_t error = {0};
    char values[4][AUDIT_QUERY_TEXT_MAX] = {{0}};
    char source_address[CIS_AUDIT_SOURCE_ADDRESS_MAX + 1U] = {0};
    cis_status_t status;
    filter.page_size = AUDIT_QUERY_DEFAULT_PAGE;
    if (!audit_cookie(request, "cis_session", &token, &token_length) ||
        token == NULL || token_length != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH) {
        audit_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    status = cis_auth_session_authenticate(
        cis_runtime_authentication_session_service(runtime),
        (cis_str_view_t){token, token_length}, &principal, &error);
    if (status != CIS_OK || principal == NULL) {
        audit_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    if (!audit_parse_query(request->target, &filter, values)) {
        cis_auth_principal_release(principal);
        audit_http_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    if (!audit_client_address(request, source_address, &context.source_address)) {
        cis_auth_principal_release(principal);
        audit_http_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    status = cis_audit_query_execute(
        cis_runtime_authentication_audit_service(runtime), principal,
        &filter, &context, &result, &error);
    cis_auth_principal_release(principal);
    if (status != CIS_OK) {
        cis_audit_query_result_destroy(&result);
        if (status == CIS_ERR_PERMISSION_DENIED)
            audit_http_error(response, 403U, "PERMISSION_DENIED");
        else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
                 status == CIS_ERR_TIMEOUT || status == CIS_ERR_RETRYABLE)
            audit_http_error(response, 503U, "SERVICE_UNAVAILABLE");
        else if (status == CIS_ERR_INVALID_ARGUMENT)
            audit_http_error(response, 400U, "INVALID_ARGUMENT");
        else if (status == CIS_ERR_RESOURCE_EXHAUSTED)
            audit_http_error(response, 503U, "SERVICE_UNAVAILABLE");
        else audit_http_error(response, 500U, "INTERNAL_ERROR");
        return CIS_OK;
    }
    if (!audit_json_result(response, &result)) {
        cis_audit_query_result_destroy(&result);
        audit_http_error(response, 500U, "RESPONSE_TOO_LARGE");
        return CIS_OK;
    }
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    cis_audit_query_result_destroy(&result);
    return CIS_OK;
}

/* 分派审计事件查询路由；未知路径交由主路由继续处理。 */
cis_status_t cis_api_audit_handle(const cis_http_request_t *request,
    cis_http_response_t *response, cis_runtime_authentication_t *runtime)
{
    const char *query;
    char path[CIS_HTTP_TARGET_MAX];
    size_t length;
    if (request == NULL || response == NULL || runtime == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    query = strchr(request->target, '?');
    length = query != NULL ? (size_t)(query - request->target) :
                            strlen(request->target);
    if (length >= sizeof(path)) return CIS_ERR_NOT_FOUND;
    memcpy(path, request->target, length);
    path[length] = '\0';
    if (strcmp(path, "/api/v1/audit/events") != 0) return CIS_ERR_NOT_FOUND;
    if (strcmp(request->method, "GET") != 0) {
        audit_http_error(response, 405U, "METHOD_NOT_ALLOWED");
        return CIS_OK;
    }
    return audit_events(request, response, runtime);
}
