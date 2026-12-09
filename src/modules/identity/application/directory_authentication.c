/*
 * 中文模块说明：企业目录人员认证应用服务。
 * 每次认证创建独立 LDAP 连接，先用只读服务账号按登录名检索唯一用户，再执行用户 DN Bind。
 * 只有用户凭据验证成功且目录状态正常后，才在数据库中幂等映射主体；不会授予管理角色。
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "certservers/modules/identity/application/directory_authentication.h"

#include "certservers/modules/identity/ports/auth.h"
#include "certservers/modules/identity/ports/auth_query.h"
#include "principal_internal.h"
#include "certservers/modules/identity/ports/directory_authenticator.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DIR_AUTH_MAX_URL 255U
#define DIR_AUTH_MAX_SOURCE 64U
#define DIR_AUTH_MAX_DN 1024U
#define DIR_AUTH_MAX_ATTRIBUTE 64U
#define DIR_AUTH_MAX_PASSWORD 4096U
#define DIR_AUTH_MAX_LOGIN 128U
#define DIR_AUTH_MAX_ID 255U
#define DIR_AUTH_MAX_DISPLAY 128U

struct cis_directory_auth_service {
    cis_db_t *db;
    char url[DIR_AUTH_MAX_URL + 1U];
    char source_code[DIR_AUTH_MAX_SOURCE + 1U];
    char bind_dn[DIR_AUTH_MAX_DN + 1U];
    char *bind_password;
    size_t bind_password_length;
    char tls_trust_bundle_file[DIR_AUTH_MAX_DN + 1U];
    char user_base_dn[DIR_AUTH_MAX_DN + 1U];
    char login_attribute[DIR_AUTH_MAX_ATTRIBUTE + 1U];
    char display_name_attribute[DIR_AUTH_MAX_ATTRIBUTE + 1U];
    char unique_id_attribute[DIR_AUTH_MAX_ATTRIBUTE + 1U];
    uint32_t connect_timeout_seconds;
    uint32_t search_timeout_seconds;
    uint8_t use_starttls;
};

typedef struct {
    uint8_t enabled;
    uint8_t principal_type;
    uint64_t authz_version;
} directory_principal_state_t;

/* 清理敏感缓冲区，使用 volatile 写避免普通 memset 被优化掉。 */
static void directory_auth_wipe(void *memory, size_t length)
{
    volatile unsigned char *cursor = (volatile unsigned char *)memory;
    while (memory != NULL && length-- > 0U) *cursor++ = 0U;
}

/* 设置目录认证稳定错误码和消息键，不泄露 LDAP 服务器诊断或凭据。 */
static void directory_auth_error(cis_error_t *error, cis_status_t status,
                                 const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 验证 LDAP 属性名仅包含安全的描述符字符，避免配置值改变过滤器语法。 */
static int directory_auth_attribute_valid(cis_str_view_t value)
{
    size_t i;
    if (value.data == NULL || value.len == 0U || value.len > DIR_AUTH_MAX_ATTRIBUTE)
        return 0;
    for (i = 0U; i < value.len; ++i) {
        unsigned char ch = (unsigned char)value.data[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-')) return 0;
    }
    return 1;
}

/* 将借用字符串复制到固定长度配置字段，并拒绝内嵌 NUL。 */
static int directory_auth_copy(char *output, size_t capacity, cis_str_view_t input,
                                size_t minimum)
{
    if (output == NULL || input.data == NULL || input.len < minimum ||
        input.len >= capacity || memchr(input.data, '\0', input.len) != NULL)
        return 0;
    memcpy(output, input.data, input.len);
    output[input.len] = '\0';
    return 1;
}

/* 验证 LDAP URL 只使用受支持的 LDAP/LDAPS scheme。 */
static int directory_auth_url_valid(const char *url, uint8_t starttls)
{
    if (url == NULL) return 0;
    if (strncmp(url, "ldaps://", 8U) == 0) return starttls == 0U;
    if (strncmp(url, "ldap://", 7U) == 0) return starttls == 1U;
    return 0;
}

/* 目录来源编码仅允许稳定 ASCII 字符，避免身份命名空间产生歧义。 */
static int directory_auth_source_valid(cis_str_view_t source)
{
    size_t i;
    if (source.data == NULL || source.len == 0U ||
        source.len > DIR_AUTH_MAX_SOURCE) return 0;
    for (i = 0U; i < source.len; ++i) {
        unsigned char ch = (unsigned char)source.data[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'))
            return 0;
    }
    return 1;
}

/* 复制主体状态；只有启用的目录人员主体允许创建认证句柄。 */
static cis_status_t directory_auth_copy_principal(
    const cis_auth_principal_record_t *record, void *user_data,
    cis_error_t *error)
{
    directory_principal_state_t *state = (directory_principal_state_t *)user_data;
    if (record == NULL || state == NULL || record->id == 0U ||
        record->principal_type != CIS_AUTH_PRINCIPAL_DIRECTORY_USER) {
        directory_auth_error(error, CIS_ERR_INTEGRITY,
                             "auth.directory_principal_type_invalid");
        return CIS_ERR_INTEGRITY;
    }
    state->enabled = record->enabled;
    state->principal_type = record->principal_type;
    state->authz_version = record->authz_version;
    return CIS_OK;
}

/* 创建目录认证服务，要求服务账号凭据、稳定 ID 属性及 TLS 严格校验配置齐全。 */
cis_status_t cis_directory_auth_service_create(
    cis_db_t *db, const cis_directory_auth_config_t *config,
    cis_directory_auth_service_t **out_service, cis_error_t *out_error)
{
    cis_directory_auth_service_t *service;
    if (out_service != NULL) *out_service = NULL;
    if (db == NULL || config == NULL || out_service == NULL ||
        config->bind_password.data == NULL || config->bind_password.len == 0U ||
        config->bind_password.len > DIR_AUTH_MAX_PASSWORD ||
        config->verify_server_certificate != 1U ||
        config->connect_timeout_seconds == 0U || config->connect_timeout_seconds > 60U ||
        config->search_timeout_seconds == 0U || config->search_timeout_seconds > 60U ||
        config->use_starttls > 1U ||
        !directory_auth_attribute_valid(config->login_attribute) ||
        !directory_auth_attribute_valid(config->display_name_attribute) ||
        !directory_auth_attribute_valid(config->unique_id_attribute) ||
        config->unique_id_attribute.len != 11U ||
        memcmp(config->unique_id_attribute.data, "eidmpUserID", 11U) != 0) {
        directory_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.directory_config_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service = (cis_directory_auth_service_t *)calloc(1U, sizeof(*service));
    if (service == NULL) {
        directory_auth_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                             "auth.directory_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    if (!directory_auth_copy(service->url, sizeof(service->url), config->url, 8U) ||
        !directory_auth_copy(service->source_code, sizeof(service->source_code),
                             config->source_code, 1U) ||
        !directory_auth_source_valid(config->source_code) ||
        !directory_auth_copy(service->bind_dn, sizeof(service->bind_dn), config->bind_dn, 1U) ||
        !directory_auth_copy(service->tls_trust_bundle_file, sizeof(service->tls_trust_bundle_file),
                             config->tls_trust_bundle_file, 1U) ||
        !directory_auth_copy(service->user_base_dn, sizeof(service->user_base_dn),
                             config->user_base_dn, 1U) ||
        !directory_auth_copy(service->login_attribute, sizeof(service->login_attribute),
                             config->login_attribute, 1U) ||
        !directory_auth_copy(service->display_name_attribute, sizeof(service->display_name_attribute),
                             config->display_name_attribute, 1U) ||
        !directory_auth_copy(service->unique_id_attribute, sizeof(service->unique_id_attribute),
                             config->unique_id_attribute, 1U) ||
        !directory_auth_url_valid(service->url, config->use_starttls)) {
        directory_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.directory_config_invalid");
        directory_auth_wipe(service, sizeof(*service));
        free(service);
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service->bind_password = (char *)malloc(config->bind_password.len);
    if (service->bind_password == NULL) {
        directory_auth_wipe(service, sizeof(*service));
        free(service);
        directory_auth_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                             "auth.directory_secret_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    memcpy(service->bind_password, config->bind_password.data,
           config->bind_password.len);
    service->bind_password_length = config->bind_password.len;
    service->db = db;
    service->connect_timeout_seconds = config->connect_timeout_seconds;
    service->search_timeout_seconds = config->search_timeout_seconds;
    service->use_starttls = config->use_starttls;
    *out_service = service;
    directory_auth_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 从 INI 配置中读取必需字符串并生成借用视图。 */
static int directory_auth_config_value(const cis_config_t *config,
                                       const char *key, cis_str_view_t *out)
{
    const char *value = cis_config_get(config, "ldap", key);
    if (value == NULL || value[0] == '\0' || out == NULL) return 0;
    out->data = value;
    out->len = strlen(value);
    return 1;
}

/* 严格解析目录连接超时，拒绝符号、空值、溢出和超出范围的参数。 */
static int directory_auth_config_timeout(const cis_config_t *config,
                                         const char *key, uint32_t *out)
{
    const char *value = cis_config_get(config, "ldap", key);
    char *end = NULL;
    unsigned long parsed;
    if (value == NULL || value[0] == '\0' || out == NULL) return 0;
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' ||
        parsed == 0UL || parsed > 60UL) return 0;
    *out = (uint32_t)parsed;
    return 1;
}

/* 严格解析 true/false 布尔配置，不接受含糊的其他写法。 */
static int directory_auth_config_bool(const cis_config_t *config,
                                      const char *key, uint8_t *out)
{
    const char *value = cis_config_get(config, "ldap", key);
    if (value == NULL || out == NULL) return 0;
    if (strcmp(value, "true") == 0) { *out = 1U; return 1; }
    if (strcmp(value, "false") == 0) { *out = 0U; return 1; }
    return 0;
}

/* 从受保护的服务密码文件读取秘密，拒绝链接、非普通文件和可被其他用户修改的文件。 */
static int directory_auth_read_secret(const char *path, char *buffer,
                                      size_t capacity, size_t *out_length)
{
    struct stat info;
    size_t total = 0U, expected;
    int fd;
    if (out_length != NULL) *out_length = 0U;
    if (path == NULL || buffer == NULL || out_length == NULL || capacity < 2U)
        return 0;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
        (info.st_mode & (S_IROTH | S_IWGRP | S_IWOTH)) != 0 ||
        (info.st_uid != 0U && info.st_uid != geteuid()) ||
        info.st_size <= 0 || (uintmax_t)info.st_size >= capacity) {
        close(fd);
        return 0;
    }
    expected = (size_t)info.st_size;
    while (total < expected) {
        ssize_t count = read(fd, buffer + total, expected - total);
        if (count <= 0) {
            close(fd);
            directory_auth_wipe(buffer, capacity);
            return 0;
        }
        total += (size_t)count;
    }
    close(fd);
    if (memchr(buffer, '\0', total) != NULL) {
        directory_auth_wipe(buffer, capacity);
        return 0;
    }
    while (total > 0U && (buffer[total - 1U] == '\n' ||
                          buffer[total - 1U] == '\r')) --total;
    if (total == 0U) {
        directory_auth_wipe(buffer, capacity);
        return 0;
    }
    *out_length = total;
    return 1;
}

/* 从 cis.conf 读取目录服务参数，并安全读取服务账号密码文件。 */
cis_status_t cis_directory_auth_service_create_from_config(
    cis_db_t *db, const cis_config_t *config,
    cis_directory_auth_service_t **out_service, cis_error_t *out_error)
{
    cis_directory_auth_config_t values;
    cis_str_view_t password_file;
    char secret[DIR_AUTH_MAX_PASSWORD + 1U] = {0};
    size_t secret_length = 0U;
    cis_status_t status;
    memset(&values, 0, sizeof(values));
    if (out_service != NULL) *out_service = NULL;
    if (db == NULL || config == NULL || out_service == NULL ||
        !directory_auth_config_value(config, "url", &values.url) ||
        !directory_auth_config_value(config, "source_code", &values.source_code) ||
        !directory_auth_config_value(config, "bind_dn", &values.bind_dn) ||
        !directory_auth_config_value(config, "bind_password_file", &password_file) ||
        !directory_auth_config_value(config, "tls_trust_bundle_file", &values.tls_trust_bundle_file) ||
        !directory_auth_config_value(config, "user_base_dn", &values.user_base_dn) ||
        !directory_auth_config_value(config, "login_attribute", &values.login_attribute) ||
        !directory_auth_config_value(config, "display_name_attribute",
                                     &values.display_name_attribute) ||
        !directory_auth_config_value(config, "unique_id_attribute",
                                     &values.unique_id_attribute) ||
        !directory_auth_config_timeout(config, "connect_timeout_seconds",
                                       &values.connect_timeout_seconds) ||
        !directory_auth_config_timeout(config, "search_timeout_seconds",
                                       &values.search_timeout_seconds) ||
        !directory_auth_config_bool(config, "use_starttls", &values.use_starttls) ||
        !directory_auth_config_bool(config, "verify_server_certificate",
                                    &values.verify_server_certificate)) {
        directory_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.directory_config_missing_or_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (!directory_auth_read_secret(
            password_file.data, secret, sizeof(secret), &secret_length)) {
        directory_auth_error(out_error, CIS_ERR_PERMISSION_DENIED,
                             "auth.directory_secret_file_unavailable");
        return CIS_ERR_PERMISSION_DENIED;
    }
    values.bind_password = (cis_bytes_view_t){
        (const uint8_t *)secret, secret_length
    };
    status = cis_directory_auth_service_create(db, &values, out_service, out_error);
    directory_auth_wipe(secret, sizeof(secret));
    return status;
}

/* 销毁目录认证服务并擦除长期驻留内存的服务绑定凭据。 */
void cis_directory_auth_service_destroy(cis_directory_auth_service_t *service)
{
    if (service == NULL) return;
    if (service->bind_password != NULL) {
        directory_auth_wipe(service->bind_password, service->bind_password_length);
        free(service->bind_password);
    }
    directory_auth_wipe(service, sizeof(*service));
    free(service);
}

/* 执行员工目录认证、稳定身份映射和主体句柄创建；目录或数据库异常均失败关闭。 */
cis_status_t cis_directory_authenticate(
    cis_directory_auth_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_auth_principal_t **out_principal,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    char external_id[DIR_AUTH_MAX_ID + 1U] = {0};
    char display_name[DIR_AUTH_MAX_DISPLAY + 1U] = {0};
    char identity_namespace[DIR_AUTH_MAX_SOURCE + 16U] = {0};
    cis_auth_principal_input_t input;
    cis_db_txn_t *txn = NULL;
    directory_principal_state_t state = {0U, 0U, 0U};
    cis_auth_principal_t *principal = NULL;
    uint64_t principal_id = 0U;
    cis_status_t status;
    cis_directory_authenticator_config_t ldap_config;
    cis_directory_identity_t directory_identity;
    status = CIS_ERR_PERMISSION_DENIED;
    if (out_principal != NULL) *out_principal = NULL;
    if (service == NULL || out_principal == NULL || login_name.data == NULL ||
        login_name.len == 0U || login_name.len > DIR_AUTH_MAX_LOGIN ||
        memchr(login_name.data, '\0', login_name.len) != NULL ||
        password.data == NULL || password.len == 0U || password.len > DIR_AUTH_MAX_PASSWORD) {
        directory_auth_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                             "auth.directory_login_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    memset(&ldap_config, 0, sizeof(ldap_config));
    ldap_config.url = (cis_str_view_t){service->url, strlen(service->url)};
    ldap_config.bind_dn = (cis_str_view_t){service->bind_dn, strlen(service->bind_dn)};
    ldap_config.bind_password = (cis_bytes_view_t){(const uint8_t *)service->bind_password, service->bind_password_length};
    ldap_config.tls_trust_bundle_file = (cis_str_view_t){service->tls_trust_bundle_file, strlen(service->tls_trust_bundle_file)};
    ldap_config.user_base_dn = (cis_str_view_t){service->user_base_dn, strlen(service->user_base_dn)};
    ldap_config.login_attribute = (cis_str_view_t){service->login_attribute, strlen(service->login_attribute)};
    ldap_config.display_name_attribute = (cis_str_view_t){service->display_name_attribute, strlen(service->display_name_attribute)};
    ldap_config.unique_id_attribute = (cis_str_view_t){service->unique_id_attribute, strlen(service->unique_id_attribute)};
    ldap_config.connect_timeout_seconds = service->connect_timeout_seconds;
    ldap_config.search_timeout_seconds = service->search_timeout_seconds;
    ldap_config.use_starttls = service->use_starttls;
    status = cis_ldap_directory_authenticate(&ldap_config, login_name, password,
                                              &directory_identity, out_error);
    if (status != CIS_OK) goto cleanup;
    memcpy(external_id, directory_identity.external_id, sizeof(external_id));
    memcpy(display_name, directory_identity.display_name, sizeof(display_name));
    (void)snprintf(identity_namespace, sizeof(identity_namespace),
                   "directory:%s", service->source_code);
    if (display_name[0] == '\0') {
        size_t copy_length = login_name.len < DIR_AUTH_MAX_DISPLAY
            ? login_name.len : DIR_AUTH_MAX_DISPLAY;
        memcpy(display_name, login_name.data, copy_length);
        display_name[copy_length] = '\0';
    }
    memset(&input, 0, sizeof(input));
    input.type = CIS_AUTH_PRINCIPAL_DIRECTORY_USER;
    input.identity_namespace = (cis_str_view_t){identity_namespace, strlen(identity_namespace)};
    input.external_subject_id = (cis_str_view_t){external_id, strlen(external_id)};
    input.display_name = (cis_str_view_t){display_name, strlen(display_name)};

    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto cleanup;
    status = cis_auth_repository_get_or_create_directory_principal(
        txn, &input, &principal_id, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_auth_repository_get_principal_for_update(
        txn, principal_id, directory_auth_copy_principal, &state, out_error);
    if (status != CIS_OK) goto rollback;
    if (state.enabled == 0U) {
        status = CIS_ERR_PERMISSION_DENIED;
        directory_auth_error(out_error, status, "auth.directory.principal_disabled");
        goto rollback;
    }
    status = cis_auth_principal_create_internal(
        principal_id, state.authz_version, &principal, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    if (status != CIS_OK) goto cleanup;
    *out_principal = principal;
    principal = NULL;
    directory_auth_error(out_error, CIS_OK, "ok");
    goto cleanup;

rollback:
    (void)cis_db_txn_rollback(txn, NULL);
cleanup:
    if (principal != NULL) cis_auth_principal_release(principal);
    if (txn != NULL) cis_db_txn_destroy(txn);
    directory_auth_wipe(&directory_identity, sizeof(directory_identity));
    directory_auth_wipe(&ldap_config, sizeof(ldap_config));
    directory_auth_wipe(external_id, sizeof(external_id));
    directory_auth_wipe(display_name, sizeof(display_name));
    directory_auth_wipe(identity_namespace, sizeof(identity_namespace));
    return status;
}
