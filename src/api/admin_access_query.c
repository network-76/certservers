/*
 * 中文模块说明：管理员权限管理只读 HTTP 查询适配。
 * 所有查询先执行精确权限点检查，再在同一 READ COMMITTED 事务中读取 Repository。
 */
#include "admin_access_internal.h"
#include "certservers/api/authorization.h"
#include "certservers/modules/authorization/ports/auth_management.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ADMIN_PAGE_DEFAULT 50U

typedef struct {
    char *buffer;
    size_t capacity;
    size_t used;
    size_t count;
} admin_writer_t;

/* 向有界 JSON 响应缓冲区追加字节。 */
static int admin_append(admin_writer_t *writer, const char *value, size_t length)
{
    if (writer->used > writer->capacity || length > writer->capacity - writer->used)
        return 0;
    memcpy(writer->buffer + writer->used, value, length);
    writer->used += length;
    return 1;
}

/* 将字符串安全编码为 JSON 字符串。 */
static int admin_json_string(admin_writer_t *writer, const char *value, size_t length)
{
    size_t i;
    if (!admin_append(writer, "\"", 1U)) return 0;
    for (i = 0U; i < length; ++i) {
        unsigned char ch = (unsigned char)value[i];
        char escaped[7];
        size_t n = 1U;
        if (ch == '"' || ch == '\\') {
            escaped[0] = '\\'; escaped[1] = (char)ch; n = 2U;
        } else if (ch < 0x20U) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned int)ch);
            n = 6U;
        } else escaped[0] = (char)ch;
        if (!admin_append(writer, escaped, n)) return 0;
    }
    return admin_append(writer, "\"", 1U);
}

/* 输出可空字符串视图；数据库 NULL 映射为 JSON null。 */
static int admin_json_view(admin_writer_t *writer, cis_str_view_t value)
{
    if (value.data == NULL) return admin_append(writer, "null", 4U);
    return admin_json_string(writer, value.data, value.len);
}

/* 输出无符号整数。 */
static int admin_json_u64(admin_writer_t *writer, uint64_t value)
{
    char number[32];
    int length = snprintf(number, sizeof(number), "%" PRIu64, value);
    return length > 0 && (size_t)length < sizeof(number) &&
        admin_append(writer, number, (size_t)length);
}

/* 输出布尔值。 */
static int admin_json_bool(admin_writer_t *writer, int value)
{
    return admin_append(writer, value ? "true" : "false", value ? 4U : 5U);
}

/* 输出一条记录前的逗号，并递增当前页记录计数。 */
static int admin_json_item_start(admin_writer_t *writer)
{
    if (writer->count > 0U && !admin_append(writer, ",", 1U)) return 0;
    writer->count++;
    return 1;
}

/* 解析管理列表分页参数；只接受 page_size、after_id 和 principal_id。 */
static int admin_parse_query(const char *target, uint32_t *page_size,
                             uint64_t *after_id, uint64_t *principal_id)
{
    const char *query = strchr(target, '?');
    unsigned int seen = 0U;
    *page_size = ADMIN_PAGE_DEFAULT; *after_id = 0U; *principal_id = 0U;
    if (query == NULL) return 1;
    ++query;
    while (*query != '\0') {
        const char *amp = strchr(query, '&');
        const char *equal = strchr(query, '=');
        size_t length = amp != NULL ? (size_t)(amp - query) : strlen(query);
        char key[32], value[32], *end = NULL;
        size_t key_length, value_length;
        unsigned int bit;
        unsigned long long parsed;
        if (equal == NULL || equal >= query + length) return 0;
        key_length = (size_t)(equal - query);
        value_length = length - key_length - 1U;
        if (key_length == 0U || key_length >= sizeof(key) ||
            value_length == 0U || value_length >= sizeof(value)) return 0;
        memcpy(key, query, key_length); key[key_length] = '\0';
        memcpy(value, equal + 1, value_length); value[value_length] = '\0';
        if (strcmp(key, "page_size") == 0) bit = 1U;
        else if (strcmp(key, "after_id") == 0) bit = 2U;
        else if (strcmp(key, "principal_id") == 0) bit = 4U;
        else return 0;
        if ((seen & bit) != 0U) return 0;
        seen |= bit;
        if (value[0] == '-' || value[0] == '+') return 0;
        errno = 0; parsed = strtoull(value, &end, 10);
        if (errno != 0 || end == value || *end != '\0') return 0;
        if (bit == 1U) {
            if (parsed == 0U || parsed > CIS_AUTH_MANAGEMENT_PAGE_MAX) return 0;
            *page_size = (uint32_t)parsed;
        } else if (bit == 2U) *after_id = (uint64_t)parsed;
        else *principal_id = (uint64_t)parsed;
        if (amp == NULL) break;
        query = amp + 1;
        if (*query == '\0') return 0;
    }
    return 1;
}

/* 从路径中解析指定前缀和后缀之间的正整数 ID。 */
static int admin_path_id(const char *path, const char *prefix,
                         const char *suffix, uint64_t *id)
{
    size_t prefix_length = strlen(prefix), suffix_length = strlen(suffix);
    const char *start, *end;
    char number[32], *tail = NULL;
    unsigned long long parsed;
    if (strncmp(path, prefix, prefix_length) != 0) return 0;
    start = path + prefix_length;
    end = path + strlen(path);
    if ((size_t)(end - start) <= suffix_length ||
        strcmp(end - suffix_length, suffix) != 0) return 0;
    if ((size_t)(end - suffix_length - start) >= sizeof(number)) return 0;
    memcpy(number, start, (size_t)(end - suffix_length - start));
    number[end - suffix_length - start] = '\0';
    if (number[0] == '\0' || number[0] == '-') return 0;
    errno = 0; parsed = strtoull(number, &tail, 10);
    if (errno != 0 || tail == number || *tail != '\0' || parsed == 0U) return 0;
    *id = (uint64_t)parsed;
    return 1;
}

/* 追加账户查询记录；密码哈希、失败锁定秘密和会话数据不会返回。 */
static cis_status_t admin_account_row(const cis_admin_account_record_t *row,
                                      void *context, cis_error_t *error)
{
    admin_writer_t *w = (admin_writer_t *)context;
    (void)error;
    if (!admin_json_item_start(w) || !admin_append(w, "{\"principal_id\":", 16U) ||
        !admin_json_u64(w, row->principal_id) ||
        !admin_append(w, ",\"login_name\":", 14U) ||
        !admin_json_view(w, row->login_name) ||
        !admin_append(w, ",\"display_name\":", 16U) ||
        !admin_json_view(w, row->display_name) ||
        !admin_append(w, ",\"principal_enabled\":", 21U) ||
        !admin_json_bool(w, row->principal_enabled != 0U) ||
        !admin_append(w, ",\"account_status\":", 18U) ||
        !admin_json_u64(w, row->account_status) ||
        !admin_append(w, ",\"failed_login_count\":", 22U) ||
        !admin_json_u64(w, row->failed_login_count) ||
        !admin_append(w, ",\"last_login_at\":", 17U) ||
        !admin_json_view(w, row->last_login_at) ||
        !admin_append(w, "}", 1U)) return CIS_ERR_RESOURCE_EXHAUSTED;
    return CIS_OK;
}

/* 追加角色查询记录。 */
static cis_status_t admin_role_row(const cis_auth_role_record_t *row,
                                    void *context, cis_error_t *error)
{
    admin_writer_t *w = (admin_writer_t *)context;
    (void)error;
    if (!admin_json_item_start(w) || !admin_append(w, "{\"role_id\":", 11U) ||
        !admin_json_u64(w, row->role_id) ||
        !admin_append(w, ",\"role_code\":", 13U) ||
        !admin_json_view(w, row->role_code) ||
        !admin_append(w, ",\"role_name\":", 13U) ||
        !admin_json_view(w, row->role_name) ||
        !admin_append(w, ",\"description\":", 15U) ||
        !admin_json_view(w, row->description) ||
        !admin_append(w, ",\"is_builtin\":", 14U) ||
        !admin_json_bool(w, row->is_builtin != 0U) ||
        !admin_append(w, ",\"enabled\":", 11U) ||
        !admin_json_bool(w, row->enabled != 0U) ||
        !admin_append(w, ",\"permission_count\":", 20U) ||
        !admin_json_u64(w, row->permission_count) ||
        !admin_append(w, "}", 1U)) return CIS_ERR_RESOURCE_EXHAUSTED;
    return CIS_OK;
}

/* 追加权限点查询记录。 */
static cis_status_t admin_permission_row(const cis_auth_permission_record_t *row,
                                          void *context, cis_error_t *error)
{
    admin_writer_t *w = (admin_writer_t *)context;
    (void)error;
    if (!admin_json_item_start(w) || !admin_append(w, "{\"permission_id\":", 17U) ||
        !admin_json_u64(w, row->permission_id) ||
        !admin_append(w, ",\"permission_code\":", 19U) ||
        !admin_json_view(w, row->permission_code) ||
        !admin_append(w, ",\"resource_type\":", 17U) ||
        !admin_json_view(w, row->resource_type) ||
        !admin_append(w, ",\"action_code\":", 15U) ||
        !admin_json_view(w, row->action_code) ||
        !admin_append(w, ",\"description\":", 15U) ||
        !admin_json_view(w, row->description) ||
        !admin_append(w, "}", 1U)) return CIS_ERR_RESOURCE_EXHAUSTED;
    return CIS_OK;
}

/* 追加主体角色分配查询记录。 */
static cis_status_t admin_assignment_row(const cis_auth_assignment_record_t *row,
                                          void *context, cis_error_t *error)
{
    admin_writer_t *w = (admin_writer_t *)context;
    (void)error;
    if (!admin_json_item_start(w) || !admin_append(w, "{\"assignment_id\":", 17U) ||
        !admin_json_u64(w, row->assignment_id) ||
        !admin_append(w, ",\"principal_id\":", 16U) ||
        !admin_json_u64(w, row->principal_id) ||
        !admin_append(w, ",\"role_id\":", 11U) ||
        !admin_json_u64(w, row->role_id) ||
        !admin_append(w, ",\"role_code\":", 13U) ||
        !admin_json_view(w, row->role_code) ||
        !admin_append(w, ",\"role_name\":", 13U) ||
        !admin_json_view(w, row->role_name) ||
        !admin_append(w, ",\"scope_type\":", 14U) ||
        !admin_json_u64(w, row->scope_type) ||
        !admin_append(w, ",\"scope_object_id\":", 19U) ||
        !admin_json_view(w, row->scope_object_id) ||
        !admin_append(w, ",\"enabled\":", 11U) ||
        !admin_json_bool(w, row->enabled != 0U) ||
        !admin_append(w, ",\"valid_from\":", 14U) ||
        !admin_json_view(w, row->valid_from) ||
        !admin_append(w, ",\"valid_until\":", 15U) ||
        !admin_json_view(w, row->valid_until) ||
        !admin_append(w, "}", 1U)) return CIS_ERR_RESOURCE_EXHAUSTED;
    return CIS_OK;
}

/* 将 Repository/授权错误映射为稳定 HTTP 错误码。 */
static void admin_status_error(cis_http_response_t *response, cis_status_t status)
{
    if (status == CIS_ERR_PERMISSION_DENIED)
        admin_error(response, 403U, "PERMISSION_DENIED");
    else if (status == CIS_ERR_INVALID_ARGUMENT)
        admin_error(response, 400U, "INVALID_ARGUMENT");
    else if (status == CIS_ERR_NOT_FOUND)
        admin_error(response, 404U, "RESOURCE_NOT_FOUND");
    else if (status == CIS_ERR_INVALID_STATE)
        admin_error(response, 409U, "RESOURCE_CONFLICT");
    else if (status == CIS_ERR_CONFLICT)
        admin_error(response, 409U, "RESOURCE_CONFLICT");
    else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
             status == CIS_ERR_TIMEOUT || status == CIS_ERR_RETRYABLE ||
             status == CIS_ERR_RESOURCE_EXHAUSTED)
        admin_error(response, 503U, "SERVICE_UNAVAILABLE");
    else admin_error(response, 500U, "INTERNAL_ERROR");
}

/* 执行带权限检查的只读查询，并在成功后提交查询事务。 */
static cis_status_t admin_query(cis_http_response_t *response,
    cis_runtime_authentication_t *runtime, const cis_auth_principal_t *principal,
    const char *permission, const char *resource, const char *path,
    const char *target)
{
    const cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    cis_db_txn_t *txn = NULL;
    cis_error_t error = {0};
    cis_status_t status;
    uint32_t page_size;
    uint64_t after_id, principal_id;
    uint8_t more = 0U;
    uint64_t next = 0U;
    admin_writer_t writer = {response->body, sizeof(response->body) - 1U, 0U, 0U};
    if (!admin_parse_query(target, &page_size, &after_id, &principal_id)) {
        admin_error(response, 400U, "INVALID_ARGUMENT");
        return CIS_OK;
    }
    status = cis_api_authorization_begin(runtime, principal,
        (cis_str_view_t){permission, strlen(permission)},
        (cis_str_view_t){resource, strlen(resource)}, &scope, &txn, &error);
    if (status != CIS_OK) { admin_status_error(response, status); return CIS_OK; }
    if (!admin_append(&writer, "{\"data\":{\"items\":[", 18U)) {
        cis_api_authorization_rollback(txn);
        admin_error(response, 500U, "INTERNAL_ERROR"); return CIS_OK;
    }
    if (strcmp(path, "/api/v1/admin/accounts") == 0) {
        status = cis_auth_management_list_admin_accounts(txn, after_id, page_size,
            admin_account_row, &writer, &more, &next, &error);
    } else if (strcmp(path, "/api/v1/admin/roles") == 0) {
        status = cis_auth_management_list_roles(txn, after_id, page_size,
            admin_role_row, &writer, &more, &next, &error);
    } else if (strcmp(path, "/api/v1/admin/permissions") == 0) {
        status = cis_auth_management_list_permissions(txn, after_id, page_size,
            admin_permission_row, &writer, &more, &next, &error);
    } else {
        status = cis_auth_management_list_assignments(txn, principal_id, after_id,
            page_size, admin_assignment_row, &writer, &more, &next, &error);
    }
    if (status != CIS_OK) {
        cis_api_authorization_rollback(txn);
        admin_status_error(response, status); return CIS_OK;
    }
    if (!admin_append(&writer, "],\"has_more\":", 13U) ||
        !admin_json_bool(&writer, more != 0U) ||
        !admin_append(&writer, ",\"next_after_id\":", 17U) ||
        (more != 0U && !admin_json_u64(&writer, next)) ||
        (more == 0U && !admin_append(&writer, "null", 4U)) ||
        !admin_append(&writer, "}}", 2U)) {
        cis_api_authorization_rollback(txn);
        admin_error(response, 500U, "INTERNAL_ERROR"); return CIS_OK;
    }
    status = cis_api_authorization_commit(txn, &error);
    if (status != CIS_OK) { admin_status_error(response, status); return CIS_OK; }
    response->body[writer.used] = '\0';
    response->body_length = writer.used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    return CIS_OK;
}

/* 查询指定角色的权限点集合；授权和查询在同一 READ COMMITTED 事务内完成。 */
static cis_status_t admin_role_permissions_query(
    cis_http_response_t *response, cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, uint64_t role_id)
{
    const cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    cis_db_txn_t *txn = NULL;
    cis_error_t error = {0};
    cis_status_t status;
    admin_writer_t writer = {response->body, sizeof(response->body) - 1U, 0U, 0U};
    status = cis_api_authorization_begin(runtime, principal,
        (cis_str_view_t){"auth.role.manage", 16U},
        (cis_str_view_t){"auth_role", 9U}, &scope, &txn, &error);
    if (status != CIS_OK) { admin_status_error(response, status); return CIS_OK; }
    if (!admin_append(&writer, "{\"data\":{\"items\":[", 18U)) {
        cis_api_authorization_rollback(txn);
        admin_error(response, 500U, "INTERNAL_ERROR"); return CIS_OK;
    }
    status = cis_auth_management_list_role_permissions(
        txn, role_id, admin_permission_row, &writer, &error);
    if (status != CIS_OK) {
        cis_api_authorization_rollback(txn);
        admin_status_error(response, status); return CIS_OK;
    }
    if (!admin_append(&writer, "]}}", 3U)) {
        cis_api_authorization_rollback(txn);
        admin_error(response, 500U, "INTERNAL_ERROR"); return CIS_OK;
    }
    status = cis_api_authorization_commit(txn, &error);
    if (status != CIS_OK) { admin_status_error(response, status); return CIS_OK; }
    response->body[writer.used] = '\0';
    response->body_length = writer.used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    return CIS_OK;
}


/* 分派管理员账号、角色、权限点目录及角色分配只读查询。 */
cis_status_t cis_api_admin_access_query_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, const char *path)
{
    const char *permission = NULL, *resource = NULL;
    uint64_t role_id = 0U;
    if (request == NULL || response == NULL || runtime == NULL ||
        principal == NULL || path == NULL) return CIS_ERR_INVALID_ARGUMENT;
    if (admin_path_id(path, "/api/v1/admin/roles/", "/permissions", &role_id)) {
        if (strchr(request->target, '?') != NULL) {
            admin_error(response, 400U, "INVALID_ARGUMENT"); return CIS_OK;
        }
        return admin_role_permissions_query(response, runtime, principal, role_id);
    }
    if (strcmp(path, "/api/v1/admin/accounts") == 0) {
        permission = "admin.account.manage"; resource = "admin_account";
    } else if (strcmp(path, "/api/v1/admin/roles") == 0 ||
               strcmp(path, "/api/v1/admin/permissions") == 0) {
        permission = "auth.role.manage"; resource = "auth_role";
    } else if (strcmp(path, "/api/v1/admin/assignments") == 0) {
        permission = "auth.assignment.manage"; resource = "auth_assignment";
    } else return CIS_ERR_NOT_FOUND;
    return admin_query(response, runtime, principal, permission, resource,
                       path, request->target);
}
