/*
 * 中文模块说明：管理员权限管理 HTTP API。
 * 查询通过 READ COMMITTED 授权事务和只读 Repository 完成；所有写操作只调用统一管理应用服务，
 * 由该服务在单一事务内完成授权、数据变更与成功审计。操作者只使用路由层提供的主体句柄。
 */
#include "certservers/api/admin_access.h"
#include "admin_access_internal.h"
#include "certservers/modules/identity/application/authentication.h"
#include "certservers/modules/identity/principal.h"
#include <errno.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define ADMIN_JSON_FIELD_MAX 12U
#define ADMIN_JSON_VALUE_MAX 1024U

typedef struct {
    char key[32];
    char value[ADMIN_JSON_VALUE_MAX + 1U];
    unsigned int type;
} admin_field_t;

typedef struct {
    admin_field_t fields[ADMIN_JSON_FIELD_MAX];
    size_t count;
} admin_object_t;

/* 设置统一 JSON 错误响应。 */
static void admin_error(cis_http_response_t *response, unsigned int status,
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

/* 跳过 JSON 空白字符。 */
static void admin_json_space(const char **cursor, const char *end)
{
    while (*cursor < end && (**cursor == ' ' || **cursor == '\t' ||
           **cursor == '\r' || **cursor == '\n')) ++*cursor;
}

/* 要求非空管理请求体使用唯一 application/json Content-Type。 */
static int admin_json_content_type(const cis_http_request_t *request)
{
    const char *value = NULL;
    size_t i, count = 0U;
    for (i = 0U; i < request->header_count; ++i) {
        if (strcasecmp(request->headers[i].name, "Content-Type") == 0) {
            value = request->headers[i].value;
            ++count;
        }
    }
    if (count != 1U || value == NULL ||
        strncasecmp(value, "application/json", 16U) != 0) return 0;
    return value[16] == '\0' || value[16] == ';' ||
           value[16] == ' ' || value[16] == '\t';
}

/* 解析 JSON 字符串；支持常见转义并拒绝控制字符、NUL 和不完整转义。 */
static int admin_json_parse_string(const char **cursor, const char *end,
                                   char *output, size_t capacity, size_t *length)
{
    size_t used = 0U;
    if (*cursor >= end || *(*cursor)++ != '"') return 0;
    while (*cursor < end && **cursor != '"') {
        unsigned char ch = (unsigned char)*(*cursor)++;
        if (ch < 0x20U) return 0;
        if (ch == '\\') {
            if (*cursor >= end) return 0;
            ch = (unsigned char)*(*cursor)++;
            if (ch == 0U) return 0;
            if (ch == '"' || ch == '\\' || ch == '/') { /* 保持字符原值。 */ }
            else if (ch == 'n') ch = '\n';
            else if (ch == 'r') ch = '\r';
            else if (ch == 't') ch = '\t';
            else return 0;
        }
        if (ch == 0U || used + 1U >= capacity) return 0;
        output[used++] = (char)ch;
    }
    if (*cursor >= end || **cursor != '"') return 0;
    ++*cursor;
    output[used] = '\0';
    *length = used;
    return 1;
}

/* 严格解析扁平 JSON 对象；拒绝嵌套值、重复字段、未知类型和尾随数据。 */
static int admin_parse_object(const cis_http_request_t *request,
                              admin_object_t *object)
{
    const char *cursor;
    const char *end;
    memset(object, 0, sizeof(*object));
    if (request->body == NULL || request->body_length == 0U ||
        request->body_length > 8192U) return 0;
    cursor = (const char *)request->body;
    end = cursor + request->body_length;
    admin_json_space(&cursor, end);
    if (cursor >= end || *cursor++ != '{') return 0;
    for (;;) {
        admin_field_t *field;
        size_t key_length = 0U, value_length = 0U, i;
        admin_json_space(&cursor, end);
        if (cursor >= end) return 0;
        if (*cursor == '}') { ++cursor; break; }
        if (object->count >= ADMIN_JSON_FIELD_MAX) return 0;
        field = &object->fields[object->count];
        if (!admin_json_parse_string(&cursor, end, field->key,
                                     sizeof(field->key), &key_length) ||
            key_length == 0U) return 0;
        for (i = 0U; i < object->count; ++i)
            if (strcmp(object->fields[i].key, field->key) == 0) return 0;
        admin_json_space(&cursor, end);
        if (cursor >= end || *cursor++ != ':') return 0;
        admin_json_space(&cursor, end);
        if (cursor >= end) return 0;
        if (*cursor == '"') {
            if (!admin_json_parse_string(&cursor, end, field->value,
                sizeof(field->value), &value_length)) return 0;
            field->type = 1U;
        } else if ((size_t)(end - cursor) >= 4U &&
                   memcmp(cursor, "true", 4U) == 0) {
            memcpy(field->value, "true", 5U); cursor += 4; field->type = 2U;
        } else if ((size_t)(end - cursor) >= 5U &&
                   memcmp(cursor, "false", 5U) == 0) {
            memcpy(field->value, "false", 6U); cursor += 5; field->type = 2U;
        } else {
            const char *start = cursor;
            if (*cursor == '-') return 0;
            while (cursor < end && *cursor >= '0' && *cursor <= '9') ++cursor;
            if (cursor == start || (size_t)(cursor - start) >= sizeof(field->value) ||
                ((size_t)(cursor - start) > 1U && *start == '0')) return 0;
            memcpy(field->value, start, (size_t)(cursor - start));
            field->value[cursor - start] = '\0';
            field->type = 3U;
        }
        object->count++;
        admin_json_space(&cursor, end);
        if (cursor < end && *cursor == ',') {
            ++cursor; admin_json_space(&cursor, end);
            if (cursor >= end || *cursor == '}') return 0;
            continue;
        }
        if (cursor < end && *cursor == '}') { ++cursor; break; }
        return 0;
    }
    admin_json_space(&cursor, end);
    return cursor == end;
}

/* 按字段名查找 JSON 值；不存在时返回 NULL。 */
static const admin_field_t *admin_field(const admin_object_t *object,
                                        const char *name)
{
    size_t i;
    for (i = 0U; i < object->count; ++i)
        if (strcmp(object->fields[i].key, name) == 0) return &object->fields[i];
    return NULL;
}

/* 拒绝接口未声明的 JSON 字段，防止客户端附带操作者或授权信息。 */
static int admin_only_fields(const admin_object_t *object,
                             const char *const *allowed, size_t allowed_count)
{
    size_t i, j;
    for (i = 0U; i < object->count; ++i) {
        int found = 0;
        for (j = 0U; j < allowed_count; ++j)
            if (strcmp(object->fields[i].key, allowed[j]) == 0) found = 1;
        if (!found) return 0;
    }
    return 1;
}

/* 读取必需字符串字段，并验证非空和目标缓冲区边界。 */
static int admin_string_field(const admin_object_t *object, const char *name,
                              cis_str_view_t *view, int required)
{
    const admin_field_t *field = admin_field(object, name);
    if (field == NULL) return !required;
    if (field->type != 1U || (required && field->value[0] == '\0')) return 0;
    view->data = field->value;
    view->len = strlen(field->value);
    return 1;
}

/* 读取必需无符号整数，拒绝符号、溢出、非数字和零值。 */
static int admin_number_field(const admin_object_t *object, const char *name,
                              uint64_t maximum, uint64_t *value, int required)
{
    const admin_field_t *field = admin_field(object, name);
    char *end = NULL;
    unsigned long long parsed;
    if (field == NULL) return !required;
    if (field->type != 3U || field->value[0] == '\0') return 0;
    errno = 0;
    parsed = strtoull(field->value, &end, 10);
    if (errno != 0 || end == field->value || *end != '\0' || parsed > maximum)
        return 0;
    *value = (uint64_t)parsed;
    return 1;
}

/* 读取布尔字段并转换为 0/1。 */
static int admin_bool_field(const admin_object_t *object, const char *name,
                            uint8_t *value, int required)
{
    const admin_field_t *field = admin_field(object, name);
    if (field == NULL) return !required;
    if (field->type != 2U) return 0;
    *value = strcmp(field->value, "true") == 0 ? 1U : 0U;
    return 1;
}

/* 将请求目标去除查询字符串，供路由精确匹配。 */
static int admin_path(const char *target, char *path, size_t capacity)
{
    const char *query = strchr(target, '?');
    size_t length = query != NULL ? (size_t)(query - target) : strlen(target);
    if (length == 0U || length >= capacity) return 0;
    memcpy(path, target, length); path[length] = '\0';
    return 1;
}

/* 清理本次管理写请求的原始请求体，避免明文密码在缓冲区中残留。 */
static void admin_request_body_clear(const cis_http_request_t *request)
{
    if (request != NULL && request->body != NULL && request->body_length > 0U)
        OPENSSL_cleanse(request->body, request->body_length);
}

/* 将应用服务错误映射为稳定 HTTP 状态码和错误码。 */
static void admin_status_error(cis_http_response_t *response, cis_status_t status)
{
    if (status == CIS_ERR_PERMISSION_DENIED)
        admin_error(response, 403U, "PERMISSION_DENIED");
    else if (status == CIS_ERR_INVALID_ARGUMENT)
        admin_error(response, 400U, "INVALID_ARGUMENT");
    else if (status == CIS_ERR_NOT_FOUND)
        admin_error(response, 404U, "RESOURCE_NOT_FOUND");
    else if (status == CIS_ERR_CONFLICT || status == CIS_ERR_INVALID_STATE)
        admin_error(response, 409U, "RESOURCE_CONFLICT");
    else if (status == CIS_ERR_OUTCOME_UNKNOWN)
        admin_error(response, 503U, "OUTCOME_UNKNOWN");
    else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
             status == CIS_ERR_TIMEOUT || status == CIS_ERR_RETRYABLE ||
             status == CIS_ERR_RESOURCE_EXHAUSTED)
        admin_error(response, 503U, "SERVICE_UNAVAILABLE");
    else admin_error(response, 500U, "INTERNAL_ERROR");
}

/* 解析 POST/PATCH/PUT/DELETE 管理命令并统一调用事务化应用服务。 */
static cis_status_t admin_write(cis_http_request_t const *request,
    cis_http_response_t *response, cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal, const char *path)
{
    admin_object_t object;
    cis_admin_access_command_t command;
    cis_error_t error = {0};
    cis_status_t status;
    uint64_t id = 0U, secondary_id = 0U, result_id = 0U;
    uint8_t enabled = 0U;
    char password_hash[513] = {0};
    size_t password_hash_length = 0U;
    memset(&command, 0, sizeof(command));
    if (request->body_length > 0U &&
        (!admin_json_content_type(request) || !admin_parse_object(request, &object))) {
        OPENSSL_cleanse(&object, sizeof(object));
        admin_request_body_clear(request);
        admin_error(response, 400U, "INVALID_ARGUMENT"); return CIS_OK;
    }
    if (request->body_length == 0U) memset(&object, 0, sizeof(object));

    if (strcmp(path, "/api/v1/admin/accounts") == 0 &&
        strcmp(request->method, "POST") == 0) {
        cis_str_view_t login = {NULL, 0U}, display = {NULL, 0U};
        static const char *const allowed[] = {"login_name", "display_name", "password"};
        const admin_field_t *password = admin_field(&object, "password");
        if (!admin_only_fields(&object, allowed, 3U) ||
            !admin_string_field(&object, "login_name", &login, 1) ||
            !admin_string_field(&object, "display_name", &display, 0) ||
            password == NULL || password->type != 1U ||
            password->value[0] == '\0') goto invalid;
        status = cis_authentication_hash_local_password(
            cis_runtime_authentication_login_service(runtime),
            (cis_bytes_view_t){(const uint8_t *)password->value,
                               strlen(password->value)},
            password_hash, sizeof(password_hash), &password_hash_length, &error);
        if (status != CIS_OK) goto failed;
        command.operation = CIS_ADMIN_ACCESS_CREATE_LOCAL_ACCOUNT;
        command.identity_namespace = (cis_str_view_t){"local", 5U};
        command.external_subject_id = login;
        command.login_name = login;
        command.display_name = display;
        command.password_hash = (cis_str_view_t){password_hash, password_hash_length};
    } else if (admin_path_id(path, "/api/v1/admin/accounts/", "/status", &id) &&
               strcmp(request->method, "PATCH") == 0) {
        static const char *const allowed[] = {"account_status"};
        uint64_t account_status = 0U;
        if (!admin_only_fields(&object, allowed, 1U) ||
            !admin_number_field(&object, "account_status", 2U,
                                &account_status, 1) || account_status == 0U) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_SET_ACCOUNT_STATUS;
        command.principal_id = id;
        command.account_status = (uint8_t)account_status;
    } else if (admin_path_id(path, "/api/v1/admin/principals/", "/status", &id) &&
               strcmp(request->method, "PATCH") == 0) {
        { static const char *const allowed[] = {"enabled"};
          if (!admin_only_fields(&object, allowed, 1U) ||
              !admin_bool_field(&object, "enabled", &enabled, 1)) goto invalid; }
        command.operation = CIS_ADMIN_ACCESS_SET_PRINCIPAL_ENABLED;
        command.principal_id = id; command.enabled = enabled;
    } else if (strcmp(path, "/api/v1/admin/roles") == 0 &&
               strcmp(request->method, "POST") == 0) {
        static const char *const allowed[] = {"role_code", "role_name", "description"};
        cis_str_view_t code = {NULL, 0U}, name = {NULL, 0U}, description = {NULL, 0U};
        if (!admin_only_fields(&object, allowed, 3U) ||
            !admin_string_field(&object, "role_code", &code, 1) ||
            !admin_string_field(&object, "role_name", &name, 1) ||
            !admin_string_field(&object, "description", &description, 0)) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_CREATE_ROLE;
        command.role_code = code; command.role_name = name; command.description = description;
    } else if (admin_path_id(path, "/api/v1/admin/roles/", "", &id) &&
               strcmp(request->method, "PATCH") == 0) {
        static const char *const allowed[] = {"role_name", "description"};
        cis_str_view_t name = {NULL, 0U}, description = {NULL, 0U};
        if (!admin_only_fields(&object, allowed, 2U) ||
            !admin_string_field(&object, "role_name", &name, 1) ||
            !admin_string_field(&object, "description", &description, 0)) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_UPDATE_ROLE;
        command.role_id = id; command.role_name = name; command.description = description;
    } else if (admin_path_id(path, "/api/v1/admin/roles/", "/status", &id) &&
               strcmp(request->method, "PATCH") == 0) {
        { static const char *const allowed[] = {"enabled"};
          if (!admin_only_fields(&object, allowed, 1U) ||
              !admin_bool_field(&object, "enabled", &enabled, 1)) goto invalid; }
        command.operation = CIS_ADMIN_ACCESS_SET_ROLE_ENABLED;
        command.role_id = id; command.enabled = enabled;
    } else if (strncmp(path, "/api/v1/admin/roles/", 20U) == 0 &&
               strstr(path, "/permissions/") != NULL &&
               (strcmp(request->method, "PUT") == 0 ||
                strcmp(request->method, "DELETE") == 0)) {
        char role_text[32], permission_text[32];
        const char *role_start = path + 20U;
        const char *separator = strstr(role_start, "/permissions/");
        size_t role_length;
        char *end = NULL;
        unsigned long long role_number, permission_number;
        if (separator == NULL || object.count != 0U) goto invalid;
        role_length = (size_t)(separator - role_start);
        if (role_length == 0U || role_length >= sizeof(role_text) ||
            strlen(separator + 13U) == 0U ||
            strlen(separator + 13U) >= sizeof(permission_text)) goto invalid;
        memcpy(role_text, role_start, role_length); role_text[role_length] = '\0';
        (void)snprintf(permission_text, sizeof(permission_text), "%s", separator + 13U);
        errno = 0; role_number = strtoull(role_text, &end, 10);
        if (errno != 0 || end == role_text || *end != '\0' || role_number == 0U) goto invalid;
        errno = 0; permission_number = strtoull(permission_text, &end, 10);
        if (errno != 0 || end == permission_text || *end != '\0' || permission_number == 0U) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_SET_ROLE_PERMISSION;
        command.role_id = (uint64_t)role_number;
        command.permission_id = (uint64_t)permission_number;
        command.enabled = strcmp(request->method, "PUT") == 0 ? 1U : 0U;
    } else if (strcmp(path, "/api/v1/admin/assignments") == 0 &&
               strcmp(request->method, "POST") == 0) {
        static const char *const allowed[] = {"principal_id", "role_id", "scope_type", "scope_object_id"};
        uint64_t scope_type = 0U;
        cis_str_view_t scope_object = {NULL, 0U};
        if (!admin_only_fields(&object, allowed, 4U) ||
            !admin_number_field(&object, "principal_id", UINT64_MAX, &id, 1) || id == 0U ||
            !admin_number_field(&object, "role_id", UINT64_MAX, &secondary_id, 1) ||
            secondary_id == 0U ||
            !admin_number_field(&object, "scope_type", 3U, &scope_type, 1) ||
            scope_type < 1U || scope_type > 3U ||
            !admin_string_field(&object, "scope_object_id", &scope_object, 0)) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_ASSIGN_ROLE;
        command.principal_id = id; command.role_id = secondary_id;
        command.scope_type = (uint8_t)scope_type; command.scope_object_id = scope_object;
    } else if (strcmp(path, "/api/v1/admin/assignments") == 0 &&
               strcmp(request->method, "DELETE") == 0) {
        static const char *const allowed[] = {"principal_id", "role_id", "scope_type", "scope_object_id"};
        uint64_t scope_type = 0U;
        cis_str_view_t scope_object = {NULL, 0U};
        if (!admin_only_fields(&object, allowed, 4U) ||
            !admin_number_field(&object, "principal_id", UINT64_MAX, &id, 1) || id == 0U ||
            !admin_number_field(&object, "role_id", UINT64_MAX, &secondary_id, 1) ||
            secondary_id == 0U ||
            !admin_number_field(&object, "scope_type", 3U, &scope_type, 1) ||
            scope_type < 1U || scope_type > 3U ||
            !admin_string_field(&object, "scope_object_id", &scope_object, 0)) goto invalid;
        command.operation = CIS_ADMIN_ACCESS_REVOKE_ROLE;
        command.principal_id = id; command.role_id = secondary_id;
        command.scope_type = (uint8_t)scope_type; command.scope_object_id = scope_object;
    } else {
        OPENSSL_cleanse(&object, sizeof(object));
        admin_request_body_clear(request);
        admin_error(response, 404U, "RESOURCE_NOT_FOUND"); return CIS_OK;
    }

    status = cis_admin_access_execute(
        cis_runtime_authentication_admin_access_service(runtime),
        principal, &command, &result_id, &error);
    if (password_hash_length > 0U) OPENSSL_cleanse(password_hash, sizeof(password_hash));
    OPENSSL_cleanse(&object, sizeof(object));
    admin_request_body_clear(request);
    if (status != CIS_OK) goto failed;
    response->status_code = strcmp(request->method, "DELETE") == 0 ? 204U :
        (strcmp(request->method, "POST") == 0 ? 201U : 200U);
    if (response->status_code == 204U) { response->body_length = 0U; return CIS_OK; }
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    (void)snprintf(response->body, sizeof(response->body),
                   "{\"data\":{\"id\":%" PRIu64 "}}", result_id);
    response->body_length = strlen(response->body);
    return CIS_OK;

invalid:
    if (password_hash_length > 0U) OPENSSL_cleanse(password_hash, sizeof(password_hash));
    OPENSSL_cleanse(&object, sizeof(object));
    admin_request_body_clear(request);
    admin_error(response, 400U, "INVALID_ARGUMENT");
    return CIS_OK;
failed:
    if (password_hash_length > 0U) OPENSSL_cleanse(password_hash, sizeof(password_hash));
    OPENSSL_cleanse(&object, sizeof(object));
    admin_request_body_clear(request);
    admin_status_error(response, status);
    return CIS_OK;
}

/* 分派管理员账号、角色、权限点和角色分配管理 API。 */
cis_status_t cis_api_admin_access_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal)
{
    char path[CIS_HTTP_TARGET_MAX];
    if (request == NULL || response == NULL || runtime == NULL || principal == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    if (!admin_path(request->target, path, sizeof(path))) {
        admin_error(response, 400U, "INVALID_ARGUMENT"); return CIS_OK;
    }
    if (strcmp(request->method, "GET") == 0)
        return cis_api_admin_access_query_handle(
            request, response, runtime, principal, path);
    return admin_write(request, response, runtime, principal, path);
}
