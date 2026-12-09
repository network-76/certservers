#define _POSIX_C_SOURCE 200809L
/*
 * 中文模块说明：管理端登录、注销和会话查询 HTTP 适配。
 * 密码仅存在于本次请求栈内；会话令牌只通过 HttpOnly Cookie 返回，绝不进入 JSON。
 */
#include "certservers/api/authentication.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

#define AUTH_JSON_LOGIN_MAX 256U
#define AUTH_JSON_PASSWORD_MAX 1024U
#define AUTH_COOKIE_SESSION "cis_session"
#define AUTH_COOKIE_CSRF "cis_csrf"

/* 设置不包含认证细节的统一 JSON 错误响应。 */
static void auth_http_error(cis_http_response_t *response,
                            unsigned int status, const char *code)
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

/* 统计请求头出现次数，安全敏感字段不允许重复。 */
static const char *auth_single_header(const cis_http_request_t *request,
                                      const char *name, int *valid)
{
    const char *value = NULL;
    size_t i, count = 0U;
    for (i = 0U; i < request->header_count; ++i) {
        if (strcasecmp(request->headers[i].name, name) == 0) {
            value = request->headers[i].value;
            ++count;
        }
    }
    if (count > 1U) *valid = 0;
    return count == 1U ? value : NULL;
}

/* 验证浏览器 Origin 必须为 HTTPS 且与请求 Host 完全同源。 */
static int auth_origin_valid(const cis_http_request_t *request)
{
    int valid = 1;
    const char *origin = auth_single_header(request, "Origin", &valid);
    const char *host = auth_single_header(request, "Host", &valid);
    size_t host_length;
    if (!valid || origin == NULL || host == NULL ||
        strncasecmp(origin, "https://", 8U) != 0) return 0;
    origin += 8U;
    host_length = strlen(host);
    if (host_length == 0U || strlen(origin) != host_length ||
        strchr(origin, '/') != NULL || strchr(origin, '?') != NULL ||
        strchr(origin, '#') != NULL || strchr(origin, '@') != NULL) return 0;
    return strncasecmp(origin, host, host_length) == 0;
}

/* 从唯一 Cookie 请求头中读取指定 cookie；重复 Cookie 字段或同名项均拒绝。 */
static int auth_cookie_value(const cis_http_request_t *request,
                             const char *wanted, const char **out_value,
                             size_t *out_length)
{
    int valid = 1;
    const char *header = auth_single_header(request, "Cookie", &valid);
    size_t wanted_length = strlen(wanted), matches = 0U;
    *out_value = NULL;
    *out_length = 0U;
    if (!valid) return 0;
    if (header == NULL) return 1;
    while (*header != '\0') {
        const char *name, *value, *end;
        size_t name_length, value_length;
        while (*header == ' ' || *header == '\t' || *header == ';') ++header;
        if (*header == '\0') break;
        name = header;
        while (*header != '\0' && *header != '=' && *header != ';') ++header;
        if (*header != '=') return 0;
        name_length = (size_t)(header - name);
        value = ++header;
        while (*header != '\0' && *header != ';') ++header;
        end = header;
        while (end > value && (end[-1] == ' ' || end[-1] == '\t')) --end;
        value_length = (size_t)(end - value);
        if (name_length == wanted_length &&
            memcmp(name, wanted, wanted_length) == 0) {
            ++matches;
            *out_value = value;
            *out_length = value_length;
        }
        if (*header == ';') ++header;
    }
    return matches <= 1U;
}

/* 将十六进制字符转换为数值；非十六进制字符返回失败。 */
static int auth_hex_value(unsigned char ch)
{
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a' + 10);
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A' + 10);
    return -1;
}

/* 解析四位 JSON Unicode 转义序列。 */
static int auth_json_hex4(const unsigned char **cursor,
                         const unsigned char *end, uint32_t *out)
{
    uint32_t value = 0U;
    if ((size_t)(end - *cursor) < 4U) return 0;
    unsigned int i;
    for (i = 0U; i < 4U; ++i) {
        int digit = auth_hex_value((*cursor)[i]);
        if (digit < 0) return 0;
        value = (value << 4U) | (uint32_t)digit;
    }
    *cursor += 4;
    *out = value;
    return 1;
}

/* 将 Unicode 码点编码为 UTF-8，拒绝 NUL、代理区和越界码点。 */
static int auth_json_utf8(uint32_t cp, char *output, size_t capacity, size_t *used)
{
    unsigned char bytes[4];
    size_t count, i;
    if (cp == 0U || cp > 0x10ffffU || (cp >= 0xd800U && cp <= 0xdfffU)) return 0;
    if (cp <= 0x7fU) { bytes[0] = (unsigned char)cp; count = 1U; }
    else if (cp <= 0x7ffU) {
        bytes[0] = (unsigned char)(0xc0U | (cp >> 6U));
        bytes[1] = (unsigned char)(0x80U | (cp & 0x3fU)); count = 2U;
    } else if (cp <= 0xffffU) {
        bytes[0] = (unsigned char)(0xe0U | (cp >> 12U));
        bytes[1] = (unsigned char)(0x80U | ((cp >> 6U) & 0x3fU));
        bytes[2] = (unsigned char)(0x80U | (cp & 0x3fU)); count = 3U;
    } else {
        bytes[0] = (unsigned char)(0xf0U | (cp >> 18U));
        bytes[1] = (unsigned char)(0x80U | ((cp >> 12U) & 0x3fU));
        bytes[2] = (unsigned char)(0x80U | ((cp >> 6U) & 0x3fU));
        bytes[3] = (unsigned char)(0x80U | (cp & 0x3fU)); count = 4U;
    }
    if (count > capacity - *used) return 0;
    for (i = 0U; i < count; ++i) output[(*used)++] = (char)bytes[i];
    return 1;
}

/* 解析 JSON 字符串并正确处理转义、UTF-16 代理对及 UTF-8 输出。 */
static int auth_json_string(const unsigned char **cursor, const unsigned char *end,
                            char *output, size_t capacity, size_t *out_length)
{
    size_t used = 0U;
    if (*cursor >= end || *(*cursor)++ != '"') return 0;
    while (*cursor < end && **cursor != '"') {
        unsigned char ch = *(*cursor)++;
        if (ch < 0x20U) return 0;
        if (ch == '\\') {
            uint32_t cp, low;
            if (*cursor >= end) return 0;
            ch = *(*cursor)++;
            if (ch == '"' || ch == '\\' || ch == '/') cp = ch;
            else if (ch == 'b') cp = 8U;
            else if (ch == 'f') cp = 12U;
            else if (ch == 'n') cp = 10U;
            else if (ch == 'r') cp = 13U;
            else if (ch == 't') cp = 9U;
            else if (ch == 'u') {
                if (!auth_json_hex4(cursor, end, &cp)) return 0;
                if (cp >= 0xd800U && cp <= 0xdbffU) {
                    if ((size_t)(end - *cursor) < 6U ||
                        (*cursor)[0] != '\\' || (*cursor)[1] != 'u') return 0;
                    *cursor += 2;
                    if (!auth_json_hex4(cursor, end, &low) ||
                        low < 0xdc00U || low > 0xdfffU) return 0;
                    cp = 0x10000U + ((cp - 0xd800U) << 10U) + (low - 0xdc00U);
                } else if (cp >= 0xdc00U && cp <= 0xdfffU) return 0;
            } else return 0;
            if (!auth_json_utf8(cp, output, capacity, &used)) return 0;
        } else {
            if (ch >= 0x80U) {
                unsigned int count, j;
                uint32_t cp;
                if (ch >= 0xc2U && ch <= 0xdfU) { count = 2U; cp = ch & 0x1fU; }
                else if (ch >= 0xe0U && ch <= 0xefU) { count = 3U; cp = ch & 0x0fU; }
                else if (ch >= 0xf0U && ch <= 0xf4U) { count = 4U; cp = ch & 0x07U; }
                else return 0;
                if ((size_t)(end - *cursor) < count - 1U ||
                    capacity - used < count) return 0;
                output[used++] = (char)ch;
                for (j = 1U; j < count; ++j) {
                    unsigned char continuation = *(*cursor)++;
                    if ((continuation & 0xc0U) != 0x80U) return 0;
                    cp = (cp << 6U) | (continuation & 0x3fU);
                    output[used++] = (char)continuation;
                }
                if ((count == 2U && cp < 0x80U) ||
                    (count == 3U && cp < 0x800U) ||
                    (count == 4U && cp < 0x10000U) ||
                    cp > 0x10ffffU || (cp >= 0xd800U && cp <= 0xdfffU)) return 0;
            } else {
                if (used >= capacity) return 0;
                output[used++] = (char)ch;
            }
        }
    }
    if (*cursor >= end || *(*cursor)++ != '"') return 0;
    if (used >= capacity) return 0;
    output[used] = '\0';
    *out_length = used;
    return 1;
}

/* 跳过 JSON 空白字符。 */
static void auth_json_space(const unsigned char **cursor, const unsigned char *end)
{
    while (*cursor < end && (**cursor == ' ' || **cursor == '\t' ||
           **cursor == '\r' || **cursor == '\n')) ++*cursor;
}

/* 严格解析登录 JSON 对象；仅允许 provider、login_name、password 三个字符串字段。 */
static int auth_login_json(const cis_http_request_t *request,
                           char *provider, size_t provider_capacity,
                           char *login, size_t login_capacity,
                           char *password, size_t password_capacity,
                           size_t *password_length)
{
    const unsigned char *cursor = request->body;
    const unsigned char *end = request->body + request->body_length;
    unsigned int seen = 0U;
    if (cursor == NULL || request->body_length == 0U ||
        request->body_length > 4096U) return 0;
    auth_json_space(&cursor, end);
    if (cursor >= end || *cursor++ != '{') return 0;
    for (;;) {
        char key[32];
        size_t key_length, value_length;
        unsigned int bit;
        auth_json_space(&cursor, end);
        if (cursor < end && *cursor == '}') { ++cursor; break; }
        if (!auth_json_string(&cursor, end, key, sizeof(key), &key_length)) return 0;
        auth_json_space(&cursor, end);
        if (cursor >= end || *cursor++ != ':') return 0;
        auth_json_space(&cursor, end);
        if (strcmp(key, "provider") == 0) bit = 1U;
        else if (strcmp(key, "login_name") == 0) bit = 2U;
        else if (strcmp(key, "password") == 0) bit = 4U;
        else return 0;
        if ((seen & bit) != 0U) return 0;
        seen |= bit;
        if (bit == 1U) {
            if (!auth_json_string(&cursor, end, provider, provider_capacity, &value_length)) return 0;
        } else if (bit == 2U) {
            if (!auth_json_string(&cursor, end, login, login_capacity, &value_length) ||
                value_length == 0U) return 0;
        } else {
            if (!auth_json_string(&cursor, end, password, password_capacity, &value_length) ||
                value_length == 0U) return 0;
            *password_length = value_length;
        }
        auth_json_space(&cursor, end);
        if (cursor < end && *cursor == ',') { ++cursor; auth_json_space(&cursor, end); if (cursor >= end || *cursor == '}') return 0; continue; }
        if (cursor < end && *cursor == '}') { ++cursor; break; }
        return 0;
    }
    auth_json_space(&cursor, end);
    return cursor == end && seen == 7U &&
        (strcmp(provider, "local") == 0 || strcmp(provider, "directory") == 0);
}

/* 检查登录请求的媒体类型，拒绝重复字段和非 JSON 请求。 */
static int auth_json_content_type(const cis_http_request_t *request)
{
    int valid = 1;
    const char *type = auth_single_header(request, "Content-Type", &valid);
    if (!valid || type == NULL) return 0;
    return strncasecmp(type, "application/json", 16U) == 0 &&
        (type[16] == '\0' || type[16] == ';' || type[16] == ' ');
}

/* 将随机字节编码为小写十六进制字符串。 */
static void auth_hex_encode(const unsigned char *bytes, size_t length, char *output)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0U; i < length; ++i) {
        output[i * 2U] = digits[bytes[i] >> 4U];
        output[i * 2U + 1U] = digits[bytes[i] & 0x0fU];
    }
    output[length * 2U] = '\0';
}

/* 添加经过固定格式构造的 Set-Cookie 响应头。 */
static int auth_set_cookie(cis_http_response_t *response, const char *value)
{
    size_t index = response->header_count;
    if (index >= CIS_HTTP_RESPONSE_HEADER_COUNT_MAX ||
        strlen(value) >= CIS_HTTP_RESPONSE_HEADER_VALUE_MAX) return 0;
    (void)snprintf(response->headers[index].name,
                   sizeof(response->headers[index].name), "Set-Cookie");
    (void)snprintf(response->headers[index].value,
                   sizeof(response->headers[index].value), "%s", value);
    response->header_count++;
    return 1;
}

/* 生成仅允许十六进制值的 Cookie，防止令牌或响应头内容注入。 */
static int auth_cookie_header(cis_http_response_t *response,
                              const char *name, const char *value, int http_only,
                              uint32_t max_age)
{
    char header[CIS_HTTP_RESPONSE_HEADER_VALUE_MAX];
    int length = snprintf(header, sizeof(header),
        "%s=%s; Path=/api/v1; Max-Age=%u; Secure; SameSite=Strict%s",
        name, value, (unsigned int)max_age, http_only ? "; HttpOnly" : "");
    return length > 0 && (size_t)length < sizeof(header) &&
        auth_set_cookie(response, header);
}

/* 生成随机 CSRF 令牌；随机源不可用时拒绝签发会话。 */
static int auth_csrf_generate(char output[65])
{
    unsigned char random[32];
    int ok = RAND_bytes(random, sizeof(random)) == 1;
    if (ok) auth_hex_encode(random, sizeof(random), output);
    OPENSSL_cleanse(random, sizeof(random));
    return ok;
}

/* 将应用服务错误映射为稳定 HTTP 错误，不暴露账号、目录和密码校验细节。 */
static void auth_application_error(cis_http_response_t *response, cis_status_t status)
{
    if (status == CIS_ERR_PERMISSION_DENIED)
        auth_http_error(response, 401U, "AUTHENTICATION_FAILED");
    else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
             status == CIS_ERR_RETRYABLE || status == CIS_ERR_TIMEOUT)
        auth_http_error(response, 503U, "SERVICE_UNAVAILABLE");
    else
        auth_http_error(response, 400U, "INVALID_ARGUMENT");
}

/* 处理 POST 登录：校验同源 Origin，认证成功后通过安全 Cookie 交付令牌。 */
static cis_status_t auth_login(const cis_http_request_t *request,
                               cis_http_response_t *response,
                               cis_runtime_authentication_t *runtime)
{
    char provider[16] = {0}, login[AUTH_JSON_LOGIN_MAX] = {0};
    char password[AUTH_JSON_PASSWORD_MAX] = {0};
    char session_token[CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE] = {0};
    char csrf_token[65] = {0};
    size_t password_length = 0U, token_length = 0U;
    cis_error_t error = {0};
    cis_status_t status;
    cis_str_view_t login_view, metadata = {NULL, 0U};
    cis_bytes_view_t password_view;
    if (!auth_origin_valid(request) || !auth_json_content_type(request) ||
        !auth_login_json(request, provider, sizeof(provider), login, sizeof(login),
                         password, sizeof(password), &password_length)) {
        auth_http_error(response, 400U, "INVALID_ARGUMENT");
        goto done;
    }
    login_view.data = login;
    login_view.len = strlen(login);
    password_view.data = (const uint8_t *)password;
    password_view.len = password_length;
    if (strcmp(provider, "local") == 0)
        status = cis_authentication_login_local(
            cis_runtime_authentication_login_service(runtime), login_view,
            password_view, metadata, session_token, sizeof(session_token),
            &token_length, &error);
    else
        status = cis_authentication_login_directory(
            cis_runtime_authentication_login_service(runtime), login_view,
            password_view, metadata, session_token, sizeof(session_token),
            &token_length, &error);
    if (status != CIS_OK) {
        auth_application_error(response, status);
        goto done;
    }
    if (token_length != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH ||
        !auth_csrf_generate(csrf_token) ||
        !auth_cookie_header(response, AUTH_COOKIE_SESSION, session_token, 1,
                           cis_runtime_authentication_session_absolute_seconds(runtime)) ||
        !auth_cookie_header(response, AUTH_COOKIE_CSRF, csrf_token, 0,
                           cis_runtime_authentication_session_absolute_seconds(runtime))) {
        (void)cis_authentication_logout(cis_runtime_authentication_login_service(runtime),
            (cis_str_view_t){session_token, token_length}, &error);
        response->header_count = 0U;
        auth_http_error(response, 503U, "SERVICE_UNAVAILABLE");
        goto done;
    }
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    (void)snprintf(response->body, sizeof(response->body),
                   "{\"data\":{\"authenticated\":true}}");
    response->body_length = strlen(response->body);
done:
    OPENSSL_cleanse(password, sizeof(password));
    OPENSSL_cleanse(session_token, sizeof(session_token));
    OPENSSL_cleanse(csrf_token, sizeof(csrf_token));
    return CIS_OK;
}

/* 从 Cookie 与 CSRF 请求头提取并常量时间比较双提交令牌。 */
static int auth_csrf_valid(const cis_http_request_t *request)
{
    const char *cookie = NULL, *header;
    size_t cookie_length = 0U, i, matches = 0U;
    int valid = 1;
    if (!auth_cookie_value(request, AUTH_COOKIE_CSRF, &cookie, &cookie_length))
        return 0;
    header = auth_single_header(request, "X-CIS-CSRF", &valid);
    if (!valid || cookie == NULL || header == NULL ||
        cookie_length != 64U || strlen(header) != 64U) return 0;
    for (i = 0U; i < 64U; ++i)
        if (auth_hex_value((unsigned char)cookie[i]) < 0 ||
            auth_hex_value((unsigned char)header[i]) < 0) return 0;
    matches = (size_t)(CRYPTO_memcmp(cookie, header, 64U) == 0);
    return matches == 1U;
}

/* 处理注销：必须同时通过同源 Origin 和双提交 CSRF 校验。 */
static cis_status_t auth_logout(const cis_http_request_t *request,
                                cis_http_response_t *response,
                                cis_runtime_authentication_t *runtime)
{
    const char *token = NULL;
    size_t token_length = 0U;
    cis_error_t error = {0};
    cis_status_t status;
    if (!auth_origin_valid(request) || !auth_csrf_valid(request)) {
        auth_http_error(response, 403U, "CSRF_VALIDATION_FAILED");
        return CIS_OK;
    }
    if (!auth_cookie_value(request, AUTH_COOKIE_SESSION, &token, &token_length) ||
        token == NULL || token_length != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH) {
        auth_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    status = cis_authentication_logout(
        cis_runtime_authentication_login_service(runtime),
        (cis_str_view_t){token, token_length}, &error);
    if (status != CIS_OK) {
        auth_application_error(response, status);
        return CIS_OK;
    }
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    (void)snprintf(response->body, sizeof(response->body),
                   "{\"data\":{\"authenticated\":false}}");
    response->body_length = strlen(response->body);
    (void)auth_set_cookie(response, "cis_session=; Path=/api/v1; Max-Age=0; Secure; HttpOnly; SameSite=Strict");
    (void)auth_set_cookie(response, "cis_csrf=; Path=/api/v1; Max-Age=0; Secure; SameSite=Strict");
    return CIS_OK;
}

/* 将文本安全编码为 JSON 字符串，防止显示名或角色名称注入响应。 */
static int auth_json_output_string(char *buffer, size_t capacity,
                                   size_t *used, const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;
    if (*used >= capacity) return 0;
    buffer[(*used)++] = '"';
    while (*cursor != 0U) {
        char escaped[7];
        size_t length = 1U;
        if (*cursor == '"' || *cursor == '\\') {
            escaped[0] = '\\'; escaped[1] = (char)*cursor; length = 2U;
        } else if (*cursor < 0x20U) {
            (void)snprintf(escaped, sizeof(escaped), "\\u%04x",
                           (unsigned int)*cursor);
            length = 6U;
        } else escaped[0] = (char)*cursor;
        if (length > capacity - *used) return 0;
        memcpy(buffer + *used, escaped, length);
        *used += length;
        ++cursor;
    }
    if (*used >= capacity) return 0;
    buffer[(*used)++] = '"';
    return 1;
}

/* 追加有界格式化文本；缓冲区不足时失败，不保留部分响应。 */
static int auth_json_append_format(char *buffer, size_t capacity,
                                   size_t *used, const char *format,
                                   unsigned int number)
{
    int length;
    if (*used >= capacity) return 0;
    length = snprintf(buffer + *used, capacity - *used, format, number);
    if (length < 0 || (size_t)length >= capacity - *used) return 0;
    *used += (size_t)length;
    return 1;
}

/* 查询当前会话；每个请求单独验证并释放主体句柄，不缓存身份对象。 */
static cis_status_t auth_session(const cis_http_request_t *request,
                                 cis_http_response_t *response,
                                 cis_runtime_authentication_t *runtime)
{
    const char *token = NULL;
    size_t token_length = 0U, used = 0U, i;
    cis_auth_principal_t *principal = NULL;
    cis_auth_session_view_t view;
    cis_error_t error = {0};
    cis_status_t status;
    if (!auth_cookie_value(request, AUTH_COOKIE_SESSION, &token, &token_length) ||
        token == NULL || token_length != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH) {
        auth_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    status = cis_auth_session_authenticate(
        cis_runtime_authentication_session_service(runtime),
        (cis_str_view_t){token, token_length}, &principal, &error);
    if (status != CIS_OK || principal == NULL) {
        if (principal != NULL) cis_auth_principal_release(principal);
        auth_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    status = cis_auth_session_describe(
        cis_runtime_authentication_session_service(runtime), principal,
        &view, &error);
    cis_auth_principal_release(principal);
    if (status != CIS_OK) {
        if (status == CIS_ERR_RESOURCE_EXHAUSTED)
            auth_http_error(response, 503U, "SERVICE_UNAVAILABLE");
        else if (status == CIS_ERR_DEPENDENCY_UNAVAILABLE ||
                 status == CIS_ERR_TIMEOUT || status == CIS_ERR_RETRYABLE)
            auth_http_error(response, 503U, "SERVICE_UNAVAILABLE");
        else auth_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_OK;
    }
    if (!auth_json_append_format(response->body, sizeof(response->body), &used,
        "{\"data\":{\"authenticated\":true,\"principal_type\":%u,\"display_name\":",
        (unsigned int)view.principal_type)) goto response_too_large;
    if (view.has_display_name != 0U) {
        if (!auth_json_output_string(response->body, sizeof(response->body),
                                     &used, view.display_name))
            goto response_too_large;
    } else {
        if (sizeof(response->body) - used < 5U) goto response_too_large;
        memcpy(response->body + used, "null", 4U); used += 4U;
    }
    if (sizeof(response->body) - used < 11U) goto response_too_large;
    memcpy(response->body + used, ",\"roles\":[", 10U); used += 10U;
    for (i = 0U; i < view.role_count; ++i) {
        const cis_auth_session_role_view_t *role = &view.roles[i];
        if (i > 0U) {
            if (used + 1U >= sizeof(response->body)) goto response_too_large;
            response->body[used++] = ',';
        }
        if (sizeof(response->body) - used < 10U) goto response_too_large;
        memcpy(response->body + used, "{\"code\":", 8U); used += 8U;
        if (!auth_json_output_string(response->body, sizeof(response->body),
                                     &used, role->code))
            goto response_too_large;
        if (sizeof(response->body) - used < 9U) goto response_too_large;
        memcpy(response->body + used, ",\"name\":", 8U); used += 8U;
        if (!auth_json_output_string(response->body, sizeof(response->body),
                                     &used, role->name))
            goto response_too_large;
        if (!auth_json_append_format(response->body, sizeof(response->body),
            &used, ",\"scope_type\":%u,\"scope_object_id\":",
            (unsigned int)role->scope_type))
            goto response_too_large;
        if (!auth_json_output_string(response->body, sizeof(response->body),
                                     &used, role->scope_object_id))
            goto response_too_large;
        if (used + 2U >= sizeof(response->body)) goto response_too_large;
        response->body[used++] = '}';
    }
    if (used + 3U >= sizeof(response->body)) goto response_too_large;
    response->body[used++] = ']';
    response->body[used++] = '}';
    response->body[used] = '\0';
    response->body_length = used;
    response->status_code = 200U;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    OPENSSL_cleanse(&view, sizeof(view));
    return CIS_OK;

response_too_large:
    OPENSSL_cleanse(&view, sizeof(view));
    auth_http_error(response, 500U, "INTERNAL_ERROR");
    return CIS_OK;
}

/* 按接口路径分派认证 API；未知路径返回 NOT_FOUND 供总路由继续处理。 */
cis_status_t cis_api_authentication_handle(
    const cis_http_request_t *request, cis_http_response_t *response,
    cis_runtime_authentication_t *runtime)
{
    if (request == NULL || response == NULL || runtime == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    if (strcmp(request->target, "/api/v1/auth/login") == 0) {
        if (strcmp(request->method, "POST") != 0) {
            auth_http_error(response, 405U, "METHOD_NOT_ALLOWED");
            return CIS_OK;
        }
        return auth_login(request, response, runtime);
    }
    if (strcmp(request->target, "/api/v1/auth/logout") == 0) {
        if (strcmp(request->method, "POST") != 0) {
            auth_http_error(response, 405U, "METHOD_NOT_ALLOWED");
            return CIS_OK;
        }
        return auth_logout(request, response, runtime);
    }
    if (strcmp(request->target, "/api/v1/auth/session") == 0) {
        if (strcmp(request->method, "GET") != 0) {
            auth_http_error(response, 405U, "METHOD_NOT_ALLOWED");
            return CIS_OK;
        }
        return auth_session(request, response, runtime);
    }
    return CIS_ERR_NOT_FOUND;
}
