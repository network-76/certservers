/*
 * 中文模块说明：管理端 HTTP 会话中间件。
 * 在受保护路由执行前验证会话、创建本请求专用主体句柄，并对状态变更请求执行
 * HTTPS 同源与双提交 CSRF 校验。主体句柄只在请求上下文有效期内持有。
 */
#include "certservers/api/session_middleware.h"
#include "certservers/modules/identity/principal.h"
#include "certservers/modules/identity/application/auth_session.h"
#include <openssl/crypto.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* 设置中间件统一 JSON 错误响应。 */
static void session_http_error(cis_http_response_t *response,
                               unsigned int code, const char *error_code)
{
    int length;
    response->status_code = code;
    (void)snprintf(response->content_type, sizeof(response->content_type),
                   "application/json; charset=utf-8");
    length = snprintf(response->body, sizeof(response->body),
                      "{\"error\":{\"code\":\"%s\"}}", error_code);
    response->body_length = length > 0 && (size_t)length < sizeof(response->body)
        ? (size_t)length : 0U;
}

/* 读取唯一请求头；同名重复字段一律视为无效请求。 */
static const char *session_header(const cis_http_request_t *request,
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

/* 从唯一 Cookie 字段读取指定值，并拒绝重复同名 Cookie 和畸形字段。 */
static int session_cookie(const cis_http_request_t *request,
                          const char *wanted, const char **value,
                          size_t *value_length)
{
    int valid = 1;
    const char *header = session_header(request, "Cookie", &valid);
    size_t wanted_length = strlen(wanted), matches = 0U;
    *value = NULL;
    *value_length = 0U;
    if (!valid) return 0;
    if (header == NULL) return 1;
    while (*header != '\0') {
        const char *name, *start, *end;
        size_t name_length, length;
        while (*header == ' ' || *header == '\t' || *header == ';') ++header;
        if (*header == '\0') break;
        name = header;
        while (*header != '\0' && *header != '=' && *header != ';') ++header;
        if (*header != '=') return 0;
        name_length = (size_t)(header - name);
        start = ++header;
        while (*header != '\0' && *header != ';') ++header;
        end = header;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
        length = (size_t)(end - start);
        if (name_length == wanted_length &&
            memcmp(name, wanted, wanted_length) == 0) {
            ++matches;
            *value = start;
            *value_length = length;
        }
        if (*header == ';') ++header;
    }
    return matches <= 1U;
}

/* 检查 Origin 为 HTTPS 且与 Host 完全同源，不接受路径、用户信息或片段。 */
static int session_origin_valid(const cis_http_request_t *request)
{
    int valid = 1;
    const char *origin = session_header(request, "Origin", &valid);
    const char *host = session_header(request, "Host", &valid);
    size_t length;
    if (!valid || origin == NULL || host == NULL ||
        strncasecmp(origin, "https://", 8U) != 0) return 0;
    origin += 8U;
    length = strlen(host);
    return length > 0U && strlen(origin) == length &&
        strchr(origin, '/') == NULL && strchr(origin, '?') == NULL &&
        strchr(origin, '#') == NULL && strchr(origin, '@') == NULL &&
        strncasecmp(origin, host, length) == 0;
}

/* 校验 CSRF 双提交令牌格式并使用常量时间比较。 */
static int session_csrf_valid(const cis_http_request_t *request)
{
    const char *cookie = NULL, *header;
    size_t cookie_length = 0U, i;
    int valid = 1;
    if (!session_cookie(request, "cis_csrf", &cookie, &cookie_length))
        return 0;
    header = session_header(request, "X-CIS-CSRF", &valid);
    if (!valid || cookie == NULL || header == NULL ||
        cookie_length != 64U || strlen(header) != 64U) return 0;
    for (i = 0U; i < 64U; ++i) {
        if (!isxdigit((unsigned char)cookie[i]) ||
            !isxdigit((unsigned char)header[i])) return 0;
    }
    return CRYPTO_memcmp(cookie, header, 64U) == 0;
}

/* 判断 HTTP 方法是否改变服务端状态。 */
static int session_method_is_unsafe(const char *method)
{
    return strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0 &&
           strcmp(method, "OPTIONS") != 0;
}

/* 验证会话并为本请求创建主体句柄；调用方必须在请求结束时释放上下文。 */
cis_status_t cis_api_session_middleware_authenticate(
    const cis_http_request_t *request,
    cis_http_response_t *response,
    cis_runtime_authentication_t *runtime,
    cis_api_session_context_t *out_context)
{
    const char *token = NULL;
    size_t token_length = 0U;
    cis_error_t error = {0};
    cis_status_t status;
    if (out_context != NULL) out_context->principal = NULL;
    if (request == NULL || response == NULL || runtime == NULL ||
        out_context == NULL) return CIS_ERR_INVALID_ARGUMENT;
    if (!session_cookie(request, "cis_session", &token, &token_length) ||
        token == NULL || token_length != CIS_AUTH_SESSION_TOKEN_HEX_LENGTH) {
        session_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_ERR_PERMISSION_DENIED;
    }
    status = cis_auth_session_authenticate(
        cis_runtime_authentication_session_service(runtime),
        (cis_str_view_t){token, token_length},
        &out_context->principal, &error);
    if (status != CIS_OK || out_context->principal == NULL) {
        if (out_context->principal != NULL) {
            cis_auth_principal_release(out_context->principal);
            out_context->principal = NULL;
        }
        if (status != CIS_ERR_PERMISSION_DENIED &&
            status != CIS_ERR_INVALID_STATE && status != CIS_ERR_NOT_FOUND &&
            status != CIS_ERR_INVALID_ARGUMENT) {
            session_http_error(response, 503U, "SERVICE_UNAVAILABLE");
            return status;
        }
        session_http_error(response, 401U, "AUTHENTICATION_REQUIRED");
        return CIS_ERR_PERMISSION_DENIED;
    }
    if (session_method_is_unsafe(request->method) &&
        (!session_origin_valid(request) || !session_csrf_valid(request))) {
        cis_auth_principal_release(out_context->principal);
        out_context->principal = NULL;
        session_http_error(response, 403U, "CSRF_VALIDATION_FAILED");
        return CIS_ERR_PERMISSION_DENIED;
    }
    return CIS_OK;
}

/* 释放当前请求主体句柄并清空上下文，允许重复调用。 */
void cis_api_session_context_destroy(cis_api_session_context_t *context)
{
    if (context == NULL) return;
    if (context->principal != NULL)
        cis_auth_principal_release(context->principal);
    context->principal = NULL;
}
