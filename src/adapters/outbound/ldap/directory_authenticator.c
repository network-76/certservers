/* 中文模块说明：OpenLDAP 出站适配器。封装连接、TLS、Bind、搜索、属性读取及 SDK 资源释放。 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/modules/identity/ports/directory_authenticator.h"
#include <ldap.h>
#include <lber.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define LDAP_LOGIN_MAX 128U
#define LDAP_DN_MAX 1024U
#define LDAP_ATTR_MAX 64U

/* 写入稳定错误码，不向调用方泄露 LDAP 服务器诊断。 */
static void ldap_adapter_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 将借用字符串复制为有界、NUL 结尾的 LDAP 参数。 */
static int ldap_adapter_copy(char *out, size_t capacity, cis_str_view_t in)
{
    if (out == NULL || in.data == NULL || in.len == 0U || in.len >= capacity ||
        memchr(in.data, '\0', in.len) != NULL) return 0;
    memcpy(out, in.data, in.len);
    out[in.len] = '\0';
    return 1;
}

/* 按 RFC 4515 转义过滤器特殊字符，阻止登录名注入过滤器语法。 */
static int ldap_adapter_escape(cis_str_view_t in, char *out, size_t capacity)
{
    static const char hex[] = "0123456789abcdef";
    size_t i, used = 0U;
    if (in.data == NULL || in.len == 0U || out == NULL) return 0;
    for (i = 0U; i < in.len; ++i) {
        unsigned char ch = (unsigned char)in.data[i];
        if (ch == 0U || ch < 0x20U || ch == 0x7fU) return 0;
        if (ch == '*' || ch == '(' || ch == ')' || ch == '\\') {
            if (used + 3U >= capacity) return 0;
            out[used++] = '\\'; out[used++] = hex[ch >> 4U]; out[used++] = hex[ch & 15U];
        } else {
            if (used + 1U >= capacity) return 0;
            out[used++] = (char)ch;
        }
    }
    out[used] = '\0';
    return 1;
}

/* 读取 LDAP 属性唯一值；多值、空值、超长值和内嵌 NUL 均拒绝。 */
static int ldap_adapter_read_single(LDAP *ld, LDAPMessage *entry, const char *name,
                                    char *out, size_t capacity, int required)
{
    struct berval **values = ldap_get_values_len(ld, entry, name);
    size_t length;
    if (values == NULL) return required == 0;
    if (ldap_count_values_len(values) != 1 || values[0] == NULL ||
        values[0]->bv_val == NULL || values[0]->bv_len == 0U ||
        values[0]->bv_len >= capacity ||
        memchr(values[0]->bv_val, '\0', values[0]->bv_len) != NULL) {
        ldap_value_free_len(values);
        return 0;
    }
    length = values[0]->bv_len;
    memcpy(out, values[0]->bv_val, length);
    out[length] = '\0';
    ldap_value_free_len(values);
    return 1;
}

/* 只允许明确标记为 NORMAL 且未锁定、未过期的员工条目。 */
static int ldap_adapter_user_active(LDAP *ld, LDAPMessage *entry)
{
    char type[64] = {0}, expire[32] = {0}, locked[128] = {0};
    if (!ldap_adapter_read_single(ld, entry, "employeeType", type, sizeof(type), 1) ||
        strcmp(type, "NORMAL") != 0) return 0;
    if (!ldap_adapter_read_single(ld, entry, "shadowExpire", expire, sizeof(expire), 0) ||
        strcmp(expire, "1") == 0) return 0;
    if (!ldap_adapter_read_single(ld, entry, "pwdAccountLockedTime", locked, sizeof(locked), 0) ||
        locked[0] != '\0') return 0;
    return 1;
}

/* 初始化 LDAPv3 连接，强制校验证书并按配置执行 StartTLS。 */
static LDAP *ldap_adapter_connect(const cis_directory_authenticator_config_t *config,
                                  const char *url, const char *trust_file)
{
    LDAP *ld = NULL;
    struct timeval timeout;
    int version = LDAP_VERSION3, require_cert = LDAP_OPT_X_TLS_DEMAND, rc;
    timeout.tv_sec = (time_t)config->connect_timeout_seconds;
    timeout.tv_usec = 0;
    rc = ldap_initialize(&ld, url);
    if (rc != LDAP_SUCCESS || ld == NULL) return NULL;
    if (ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &version) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_TIMEOUT, &timeout) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_X_TLS_CACERTFILE, trust_file) != LDAP_OPT_SUCCESS ||
        ldap_set_option(ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &require_cert) != LDAP_OPT_SUCCESS) {
        ldap_unbind_ext_s(ld, NULL, NULL); return NULL;
    }
    if (config->use_starttls != 0U && ldap_start_tls_s(ld, NULL, NULL) != LDAP_SUCCESS) {
        ldap_unbind_ext_s(ld, NULL, NULL); return NULL;
    }
    return ld;
}

/* 使用 LDAP Simple Bind 验证服务账号或员工账号凭据。 */
static int ldap_adapter_bind(LDAP *ld, const char *dn, const unsigned char *password, size_t length)
{
    struct berval credential;
    credential.bv_val = (char *)password;
    credential.bv_len = length;
    return ldap_sasl_bind_s(ld, dn, LDAP_SASL_SIMPLE, &credential, NULL, NULL, NULL);
}

/* 执行唯一员工查询，提取稳定 ID、显示名和 DN，并确保条目状态有效。 */
static int ldap_adapter_find_user(LDAP *ld, const cis_directory_authenticator_config_t *config,
                                  const char *base_dn, const char *login_attr,
                                  const char *display_attr, const char *id_attr,
                                  cis_str_view_t login, cis_directory_identity_t *identity,
                                  char **out_dn)
{
    char escaped[LDAP_LOGIN_MAX * 3U + 1U];
    char filter[LDAP_LOGIN_MAX * 3U + LDAP_ATTR_MAX + 32U];
    char *attributes[6];
    LDAPMessage *result = NULL, *entry;
    struct timeval timeout;
    int rc, count, found = 0;
    if (!ldap_adapter_escape(login, escaped, sizeof(escaped))) return 0;
    (void)snprintf(filter, sizeof(filter), "(&(objectClass=person)(%s=%s))", login_attr, escaped);
    attributes[0] = (char *)id_attr; attributes[1] = (char *)display_attr;
    attributes[2] = "employeeType"; attributes[3] = "shadowExpire"; attributes[4] = "pwdAccountLockedTime"; attributes[5] = NULL;
    timeout.tv_sec = (time_t)config->search_timeout_seconds; timeout.tv_usec = 0;
    rc = ldap_search_ext_s(ld, base_dn, LDAP_SCOPE_SUBTREE, filter, attributes, 0,
                           NULL, NULL, &timeout, 2, &result);
    if (rc != LDAP_SUCCESS || result == NULL) goto done;
    count = ldap_count_entries(ld, result);
    if (count != 1) goto done;
    entry = ldap_first_entry(ld, result);
    if (entry == NULL || !ldap_adapter_user_active(ld, entry) ||
        !ldap_adapter_read_single(ld, entry, id_attr, identity->external_id,
                                  sizeof(identity->external_id), 1)) goto done;
    (void)ldap_adapter_read_single(ld, entry, display_attr, identity->display_name,
                                   sizeof(identity->display_name), 0);
    *out_dn = ldap_get_dn(ld, entry);
    if (*out_dn != NULL) found = 1;
done:
    if (result != NULL) ldap_msgfree(result);
    memset(escaped, 0, sizeof(escaped));
    memset(filter, 0, sizeof(filter));
    return found;
}

/* 完成服务账号查询和员工密码 Bind；所有 LDAP SDK 对象均在本函数内释放。 */
cis_status_t cis_ldap_directory_authenticate(
    const cis_directory_authenticator_config_t *config, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_directory_identity_t *out_identity, cis_error_t *out_error)
{
    char url[256], bind_dn[LDAP_DN_MAX + 1U], trust[LDAP_DN_MAX + 1U];
    char base[LDAP_DN_MAX + 1U], login_attr[LDAP_ATTR_MAX + 1U];
    char display_attr[LDAP_ATTR_MAX + 1U], id_attr[LDAP_ATTR_MAX + 1U];
    LDAP *ld = NULL;
    char *user_dn = NULL;
    cis_status_t status = CIS_ERR_PERMISSION_DENIED;
    if (config == NULL || out_identity == NULL || login_name.data == NULL ||
        login_name.len == 0U || login_name.len > LDAP_LOGIN_MAX ||
        memchr(login_name.data, '\0', login_name.len) != NULL ||
        password.data == NULL || password.len == 0U || config->bind_password.data == NULL ||
        config->bind_password.len == 0U ||
        !ldap_adapter_copy(url, sizeof(url), config->url) ||
        !ldap_adapter_copy(bind_dn, sizeof(bind_dn), config->bind_dn) ||
        !ldap_adapter_copy(trust, sizeof(trust), config->tls_trust_bundle_file) ||
        !ldap_adapter_copy(base, sizeof(base), config->user_base_dn) ||
        !ldap_adapter_copy(login_attr, sizeof(login_attr), config->login_attribute) ||
        !ldap_adapter_copy(display_attr, sizeof(display_attr), config->display_name_attribute) ||
        !ldap_adapter_copy(id_attr, sizeof(id_attr), config->unique_id_attribute)) {
        ldap_adapter_error(out_error, CIS_ERR_INVALID_ARGUMENT, "auth.directory_adapter_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(out_identity, 0, sizeof(*out_identity));
    ld = ldap_adapter_connect(config, url, trust);
    if (ld == NULL) {
        ldap_adapter_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE, "auth.directory_unavailable");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    if (ldap_adapter_bind(ld, bind_dn, config->bind_password.data, config->bind_password.len) != LDAP_SUCCESS) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        ldap_adapter_error(out_error, status, "auth.directory.service_bind_failed");
        goto done;
    }
    if (!ldap_adapter_find_user(ld, config, base, login_attr, display_attr, id_attr,
                                login_name, out_identity, &user_dn)) {
        status = CIS_ERR_PERMISSION_DENIED;
        ldap_adapter_error(out_error, status, "auth.directory.invalid_credentials");
        goto done;
    }
    {
        int rc = ldap_adapter_bind(ld, user_dn, password.data, password.len);
        if (rc != LDAP_SUCCESS) {
            status = (rc == LDAP_SERVER_DOWN || rc == LDAP_TIMEOUT || rc == LDAP_CONNECT_ERROR)
                ? CIS_ERR_DEPENDENCY_UNAVAILABLE : CIS_ERR_PERMISSION_DENIED;
            ldap_adapter_error(out_error, status,
                status == CIS_ERR_PERMISSION_DENIED ? "auth.directory.invalid_credentials" : "auth.directory.unavailable");
            goto done;
        }
    }
    ldap_adapter_error(out_error, CIS_OK, "ok");
    status = CIS_OK;
done:
    if (user_dn != NULL) ldap_memfree(user_dn);
    if (ld != NULL) ldap_unbind_ext_s(ld, NULL, NULL);
    memset(url, 0, sizeof(url)); memset(bind_dn, 0, sizeof(bind_dn));
    memset(trust, 0, sizeof(trust)); memset(base, 0, sizeof(base));
    memset(login_attr, 0, sizeof(login_attr)); memset(display_attr, 0, sizeof(display_attr));
    memset(id_attr, 0, sizeof(id_attr));
    if (status != CIS_OK) memset(out_identity, 0, sizeof(*out_identity));
    return status;
}
