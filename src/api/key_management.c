/* 中文模块说明：密钥管理只读 HTTP API；授权查询只返回非敏感元数据摘要。 */
#include "certservers/api/key_management.h"
#include "certservers/api/authorization.h"
#include "certservers/modules/key/ports/key_repository.h"
#include "certservers/modules/key/ports/key_backup.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KEY_API_PAGE_DEFAULT 20U
#define KEY_API_PAGE_MAX 99U

typedef struct {
    char *buffer;
    size_t capacity;
    size_t used;
} key_api_writer_t;

/* 设置统一 JSON 错误响应。 */
static void key_api_error(cis_http_response_t *response, unsigned int status,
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

/* 将状态码映射为稳定的 HTTP 错误响应，不泄露数据库细节。 */
static void key_api_status_error(cis_http_response_t *response, cis_status_t status)
{
    if (status == CIS_ERR_PERMISSION_DENIED)
        key_api_error(response, 403U, "PERMISSION_DENIED");
    else if (status == CIS_ERR_INVALID_ARGUMENT)
        key_api_error(response, 400U, "INVALID_ARGUMENT");
    else if (status == CIS_ERR_NOT_FOUND)
        key_api_error(response, 404U, "RESOURCE_NOT_FOUND");
    else if (status == CIS_ERR_CONFLICT || status == CIS_ERR_INVALID_STATE)
        key_api_error(response, 409U, "RESOURCE_CONFLICT");
    else if (status == CIS_ERR_OUTCOME_UNKNOWN)
        key_api_error(response, 503U, "OUTCOME_UNKNOWN");
    else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
             status == CIS_ERR_TIMEOUT || status == CIS_ERR_RETRYABLE ||
             status == CIS_ERR_RESOURCE_EXHAUSTED)
        key_api_error(response, 503U, "SERVICE_UNAVAILABLE");
    else key_api_error(response, 500U, "INTERNAL_ERROR");
}

/* 向固定容量 JSON 响应缓冲区追加字节。 */
static int key_api_append(key_api_writer_t *writer, const char *value, size_t length)
{
    if (writer->used > writer->capacity ||
        length > writer->capacity - writer->used) return 0;
    memcpy(writer->buffer + writer->used, value, length);
    writer->used += length;
    return 1;
}

/* 将 UTF-8 字符串编码为 JSON 字符串；控制字符统一转义。 */
static int key_api_json_string(key_api_writer_t *writer, cis_str_view_t value)
{
    size_t i;
    if (value.data == NULL) return key_api_append(writer, "null", 4U);
    if (!key_api_append(writer, "\"", 1U)) return 0;
    for (i = 0U; i < value.len; ++i) {
        unsigned char ch = (unsigned char)value.data[i];
        char escaped[7];
        size_t length = 1U;
        if (ch == '"' || ch == '\\') {
            escaped[0] = '\\'; escaped[1] = (char)ch; length = 2U;
        } else if (ch < 0x20U) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned int)ch);
            length = 6U;
        } else escaped[0] = (char)ch;
        if (!key_api_append(writer, escaped, length)) return 0;
    }
    return key_api_append(writer, "\"", 1U);
}

/* 将无符号整数输出为 JSON 十进制数字。 */
static int key_api_json_u64(key_api_writer_t *writer, uint64_t value)
{
    char number[32];
    int length = snprintf(number, sizeof(number), "%" PRIu64, value);
    return length > 0 && (size_t)length < sizeof(number) &&
           key_api_append(writer, number, (size_t)length);
}

/* 输出单条密钥摘要；不包含私钥密文、在线保护密钥 ID 或硬件句柄。 */
static int key_api_json_record(key_api_writer_t *writer,
                               const cis_key_list_record_t *record)
{
    return key_api_append(writer, "{\"key_id\":", 10U) &&
        key_api_json_string(writer, record->key_id) &&
        key_api_append(writer, ",\"algorithm\":", 13U) &&
        key_api_json_string(writer, record->algorithm) &&
        key_api_append(writer, ",\"key_usage\":", 13U) &&
        key_api_json_string(writer, record->key_usage) &&
        key_api_append(writer, ",\"protection_mode\":", 19U) &&
        key_api_json_string(writer, record->protection_mode) &&
        key_api_append(writer, ",\"storage_kind\":", 16U) &&
        key_api_json_string(writer, record->storage_kind) &&
        key_api_append(writer, ",\"lifecycle_state\":", 19U) &&
        key_api_json_string(writer, record->lifecycle_state) &&
        key_api_append(writer, ",\"owner_object_type\":", 21U) &&
        key_api_json_string(writer, record->owner_object_type) &&
        key_api_append(writer, ",\"owner_object_id\":", 19U) &&
        key_api_json_string(writer, record->owner_object_id) &&
        key_api_append(writer, "}", 1U);
}

/* 解析列表查询参数；只接受 limit、offset、usage 和 state，拒绝重复/未知字段。 */
static int key_api_parse_query(const char *target, uint64_t *offset,
                               size_t *limit, cis_str_view_t *usage,
                               cis_str_view_t *state,
                               char usage_buffer[16], char state_buffer[24])
{
    const char *query = strchr(target, '?');
    unsigned int seen = 0U;
    *offset = 0U;
    *limit = KEY_API_PAGE_DEFAULT;
    *usage = (cis_str_view_t){NULL, 0U};
    *state = (cis_str_view_t){NULL, 0U};
    if (query == NULL) return 1;
    ++query;
    while (*query != '\0') {
        const char *amp = strchr(query, '&');
        const char *equal = strchr(query, '=');
        size_t total = amp != NULL ? (size_t)(amp - query) : strlen(query);
        size_t key_length, value_length;
        char key[16], value[32], *end = NULL;
        unsigned long long parsed;
        unsigned int bit;
        if (equal == NULL || equal >= query + total) return 0;
        key_length = (size_t)(equal - query);
        value_length = total - key_length - 1U;
        if (key_length == 0U || key_length >= sizeof(key) ||
            value_length == 0U || value_length >= sizeof(value)) return 0;
        memcpy(key, query, key_length); key[key_length] = '\0';
        memcpy(value, equal + 1, value_length); value[value_length] = '\0';
        if (strcmp(key, "limit") == 0) bit = 1U;
        else if (strcmp(key, "offset") == 0) bit = 2U;
        else if (strcmp(key, "usage") == 0) bit = 4U;
        else if (strcmp(key, "state") == 0) bit = 8U;
        else return 0;
        if ((seen & bit) != 0U) return 0;
        seen |= bit;
        if (bit == 4U) {
            if (strcmp(value, "SIGN") != 0 && strcmp(value, "ENCRYPT") != 0)
                return 0;
            (void)snprintf(usage_buffer, 16U, "%s", value);
            *usage = (cis_str_view_t){usage_buffer, strlen(usage_buffer)};
        } else if (bit == 8U) {
            if (strcmp(value, "ACTIVE") != 0 &&
                strcmp(value, "DESTROYING") != 0 &&
                strcmp(value, "DESTROYED") != 0) return 0;
            (void)snprintf(state_buffer, 24U, "%s", value);
            *state = (cis_str_view_t){state_buffer, strlen(state_buffer)};
        } else {
            if (value[0] == '-' || value[0] == '+') return 0;
            errno = 0; parsed = strtoull(value, &end, 10);
            if (errno != 0 || end == value || *end != '\0') return 0;
            if (bit == 1U) {
                if (parsed == 0U || parsed > KEY_API_PAGE_MAX) return 0;
                *limit = (size_t)parsed;
            } else {
                if (parsed > UINT64_MAX - KEY_API_PAGE_MAX) return 0;
                *offset = (uint64_t)parsed;
            }
        }
        if (amp == NULL) break;
        query = amp + 1;
        if (*query == '\0') return 0;
    }
    return 1;
}

/* 解析密钥详情路径并严格校验 UUIDv4 风格 KEY-ID 字符。 */
static int key_api_path_id(const char *path, cis_str_view_t *key_id)
{
    static const char prefix[] = "/api/v1/admin/keys/";
    const char *value;
    size_t i;
    if (strncmp(path, prefix, sizeof(prefix) - 1U) != 0) return 0;
    value = path + sizeof(prefix) - 1U;
    if (strlen(value) != 36U) return 0;
    for (i = 0U; i < 36U; ++i) {
        char ch = value[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              ch == '-')) return 0;
    }
    *key_id = (cis_str_view_t){value, 36U};
    return 1;
}

/* 执行受保护只读查询；授权检查与 Repository 查询在同一 READ COMMITTED 事务内。 */
static cis_status_t key_api_begin_query(
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal,
    cis_db_txn_t **out_txn, cis_error_t *error)
{
    const cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    return cis_api_authorization_begin(
        runtime, principal, (cis_str_view_t){"key.manage", 10U},
        (cis_str_view_t){"key", 3U}, &scope, out_txn, error);
}

/* 查询密钥摘要列表；使用 limit+1 识别下一页且不返回敏感字段。 */
static cis_status_t key_api_list(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal)
{
    cis_key_list_record_t records[KEY_API_PAGE_MAX + 1U];
    cis_str_view_t usage, state;
    char usage_buffer[16] = {0}, state_buffer[24] = {0};
    uint64_t offset = 0U;
    size_t limit = KEY_API_PAGE_DEFAULT, count = 0U, visible, i;
    cis_db_txn_t *txn = NULL;
    cis_error_t error = {0};
    cis_status_t status;
    key_api_writer_t writer = {response->body, sizeof(response->body) - 1U, 0U};
    if (!key_api_parse_query(request->target, &offset, &limit, &usage, &state,
                             usage_buffer, state_buffer)) {
        key_api_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    status = key_api_begin_query(runtime, principal, &txn, &error);
    if (status == CIS_OK)
        status = cis_key_repository_list(txn, usage, state, offset,
            records, limit + 1U, &count, &error);
    if (status == CIS_OK) status = cis_api_authorization_commit(txn, &error);
    else cis_api_authorization_rollback(txn);
    if (status != CIS_OK) {
        key_api_status_error(response, status);
        return CIS_OK;
    }
    visible = count > limit ? limit : count;
    if (!key_api_append(&writer, "{\"data\":{\"items\":[", 18U)) goto response_full;
    for (i = 0U; i < visible; ++i) {
        if (i > 0U && !key_api_append(&writer, ",", 1U)) goto response_full;
        if (!key_api_json_record(&writer, &records[i])) goto response_full;
    }
    if (!key_api_append(&writer, "],\"has_more\":", 13U) ||
        !key_api_append(&writer, count > limit ? "true" : "false",
                        count > limit ? 4U : 5U) ||
        !key_api_append(&writer, ",\"next_offset\":", 15U)) goto response_full;
    if (count > limit) {
        if (!key_api_json_u64(&writer, offset + (uint64_t)visible)) goto response_full;
    } else if (!key_api_append(&writer, "null", 4U)) goto response_full;
    if (!key_api_append(&writer, "}}", 2U)) goto response_full;
    response->body[writer.used] = '\0';
    response->body_length = writer.used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    return CIS_OK;
response_full:
    key_api_error(response, 500U, "RESPONSE_TOO_LARGE");
    return CIS_OK;
}

/* 解析指定密钥的备份集合路径；只接受固定 UUID 与 /backups 后缀。 */
static int key_api_path_backups(const char *path, cis_str_view_t *key_id)
{
    static const char prefix[] = "/api/v1/admin/keys/";
    static const char suffix[] = "/backups";
    const char *value;
    size_t i;
    if (strncmp(path, prefix, sizeof(prefix) - 1U) != 0) return 0;
    value = path + sizeof(prefix) - 1U;
    if (strlen(value) != 36U + sizeof(suffix) - 1U ||
        strcmp(value + 36U, suffix) != 0) return 0;
    for (i = 0U; i < 36U; ++i) {
        char ch = value[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
              ch == '-')) return 0;
    }
    *key_id = (cis_str_view_t){value, 36U};
    return 1;
}

/* 输出备份副本摘要；不暴露文件定位符、封装 DEK、nonce、tag 或摘要材料。 */
static int key_api_json_backup_record(
    key_api_writer_t *writer, const cis_key_backup_record_buffer_t *record)
{
    return key_api_append(writer, "{\"backup_id\":", 13U) &&
        key_api_json_string(writer, record->record.backup_id) &&
        key_api_append(writer, ",\"key_id\":", 10U) &&
        key_api_json_string(writer, record->record.key_id) &&
        key_api_append(writer, ",\"lifecycle_state\":", 19U) &&
        key_api_json_string(writer, record->record.lifecycle_state) &&
        key_api_append(writer, "}", 1U);
}

/* 查询指定 KEY-ID 的备份副本摘要；只返回备份编号和生命周期状态。 */
static cis_status_t key_api_backup_list(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, cis_str_view_t key_id)
{
    cis_key_backup_record_buffer_t records[KEY_API_PAGE_MAX + 1U];
    cis_key_list_record_t key_record;
    cis_str_view_t unused_usage, unused_state;
    char unused_usage_buffer[16] = {0}, unused_state_buffer[24] = {0};
    uint64_t offset = 0U;
    size_t limit = KEY_API_PAGE_DEFAULT, count = 0U, visible, i;
    cis_db_txn_t *txn = NULL;
    cis_error_t error = {0};
    cis_status_t status;
    key_api_writer_t writer = {response->body, sizeof(response->body) - 1U, 0U};
    if (!key_api_parse_query(request->target, &offset, &limit,
            &unused_usage, &unused_state, unused_usage_buffer, unused_state_buffer) ||
        unused_usage.data != NULL || unused_state.data != NULL) {
        key_api_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    memset(&key_record, 0, sizeof(key_record));
    status = key_api_begin_query(runtime, principal, &txn, &error);
    if (status == CIS_OK)
        status = cis_key_repository_find_summary(txn, key_id, &key_record, &error);
    if (status == CIS_OK)
        status = cis_key_backup_repository_list_by_key(
            txn, key_id, offset, records, limit + 1U, &count, &error);
    if (status == CIS_OK) status = cis_api_authorization_commit(txn, &error);
    else cis_api_authorization_rollback(txn);
    if (status != CIS_OK) {
        key_api_status_error(response, status);
        return CIS_OK;
    }
    visible = count > limit ? limit : count;
    if (!key_api_append(&writer, "{\"data\":{\"items\":[", 18U)) goto response_full;
    for (i = 0U; i < visible; ++i) {
        if (i > 0U && !key_api_append(&writer, ",", 1U)) goto response_full;
        if (!key_api_json_backup_record(&writer, &records[i])) goto response_full;
    }
    if (!key_api_append(&writer, "],\"has_more\":", 13U) ||
        !key_api_append(&writer, count > limit ? "true" : "false",
                        count > limit ? 4U : 5U) ||
        !key_api_append(&writer, ",\"next_offset\":", 15U)) goto response_full;
    if (count > limit) {
        if (!key_api_json_u64(&writer, offset + (uint64_t)visible)) goto response_full;
    } else if (!key_api_append(&writer, "null", 4U)) goto response_full;
    if (!key_api_append(&writer, "}}", 2U)) goto response_full;
    response->body[writer.used] = '\0';
    response->body_length = writer.used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    return CIS_OK;
response_full:
    key_api_error(response, 500U, "RESPONSE_TOO_LARGE");
    return CIS_OK;
}

/* 查询单条密钥摘要；Repository 查询不加载任何私钥或设备敏感材料。 */
static cis_status_t key_api_detail(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, cis_str_view_t key_id)
{
    cis_key_list_record_t record;
    cis_db_txn_t *txn = NULL;
    cis_error_t error = {0};
    cis_status_t status;
    key_api_writer_t writer = {response->body, sizeof(response->body) - 1U, 0U};
    if (strchr(request->target, '?') != NULL) {
        key_api_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    memset(&record, 0, sizeof(record));
    status = key_api_begin_query(runtime, principal, &txn, &error);
    if (status == CIS_OK)
        status = cis_key_repository_find_summary(txn, key_id, &record, &error);
    if (status == CIS_OK) status = cis_api_authorization_commit(txn, &error);
    else cis_api_authorization_rollback(txn);
    if (status != CIS_OK) {
        key_api_status_error(response, status);
        return CIS_OK;
    }
    if (!key_api_append(&writer, "{\"data\":", 8U) ||
        !key_api_json_record(&writer, &record) ||
        !key_api_append(&writer, "}", 1U)) {
        key_api_error(response, 500U, "RESPONSE_TOO_LARGE");
        return CIS_OK;
    }
    response->body[writer.used] = '\0';
    response->body_length = writer.used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    return CIS_OK;
}

/* 分派密钥列表和详情只读 API；未启用密钥服务时不暴露资源端点。 */
cis_status_t cis_api_key_management_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime, cis_key_service_t *key_service,
    const cis_auth_principal_t *principal)
{
    char path[128];
    const char *query;
    size_t length;
    cis_str_view_t key_id;
    if (request == NULL || response == NULL || runtime == NULL ||
        key_service == NULL || principal == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    query = strchr(request->target, '?');
    length = query != NULL ? (size_t)(query - request->target) : strlen(request->target);
    if (length == 0U || length >= sizeof(path)) {
        key_api_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    memcpy(path, request->target, length); path[length] = '\0';
    if (strcmp(request->method, "GET") != 0) return CIS_ERR_NOT_FOUND;
    if (strcmp(path, "/api/v1/admin/keys") == 0)
        return key_api_list(request, response, runtime, principal);
    if (key_api_path_backups(path, &key_id))
        return key_api_backup_list(request, response, runtime, principal, key_id);
    if (key_api_path_id(path, &key_id))
        return key_api_detail(request, response, runtime, principal, key_id);
    return CIS_ERR_NOT_FOUND;
}
