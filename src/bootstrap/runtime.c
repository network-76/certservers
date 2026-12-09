#define _POSIX_C_SOURCE 200809L
/* 中文模块说明：进程启动组合根，集中创建和销毁所有外部依赖及应用服务。 */
#include "certservers/bootstrap/runtime.h"
#include "certservers/platform/config/config.h"
#include "certservers/platform/database/db.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/modules/crypto/providers/tongsuo.h"
#include "certservers/modules/key/providers/systemd_credential.h"
#include "certservers/runtime/database.h"
#include "certservers/modules/identity/application/directory_authentication.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define CIS_BOOTSTRAP_ERROR_KEY_MAX 64U

struct cis_bootstrap_runtime {
    cis_config_t *config;
    cis_db_t *database;
    cis_directory_auth_service_t *directory_auth;
    cis_runtime_authentication_t *authentication;
    cis_http_server_config_t http_config;
    cis_api_health_state_t health;
    cis_crypto_engine_t crypto_engine;
    cis_systemd_credential_provider_t credential_provider;
    cis_online_protector_t online_protector;
    cis_key_service_t key_service;
    cis_filesystem_backup_storage_t backup_storage_provider;
    cis_key_backup_storage_t backup_storage;
    uint8_t key_management_enabled;
};

/* 写入稳定错误键，不把密码、连接串等敏感配置放入错误信息。 */
static void bootstrap_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 解析严格无符号整数，拒绝空值、负数、尾随字符和溢出。 */
static int bootstrap_unsigned(const char *text, int base,
                              unsigned long maximum, unsigned long *out)
{
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0' || *text == '-') return 0;
    errno = 0;
    value = strtoul(text, &end, base);
    if (errno != 0 || end == text || *end != '\0' || value > maximum) return 0;
    *out = value;
    return 1;
}

/* 读取并验证 HTTP 服务配置，拒绝不安全的套接字权限和无效队列参数。 */
static int bootstrap_http_config(const cis_config_t *config,
                                 cis_http_server_config_t *out)
{
    const char *socket_path = cis_config_get(config, "server", "socket_path");
    const char *value;
    unsigned long mode = 0660U, workers = 4U, queue = 32U, body = 65536U;
    value = cis_config_get(config, "server", "socket_mode");
    if (value != NULL && !bootstrap_unsigned(value, 8, 0770U, &mode)) return 0;
    value = cis_config_get(config, "server", "worker_count");
    if (value != NULL && !bootstrap_unsigned(value, 10, 32U, &workers)) return 0;
    value = cis_config_get(config, "server", "queue_capacity");
    if (value != NULL && !bootstrap_unsigned(value, 10, 128U, &queue)) return 0;
    value = cis_config_get(config, "server", "max_body_size");
    if (value != NULL && !bootstrap_unsigned(value, 10, 1048576U, &body)) return 0;
    if (socket_path == NULL || socket_path[0] != '/' || workers == 0U || queue < workers || body == 0U ||
        (mode & 0007U) != 0U || (mode & 0111U) != 0U) return 0;
    memset(out, 0, sizeof(*out));
    out->socket_path = socket_path;
    out->socket_mode = (unsigned int)mode;
    out->worker_count = (size_t)workers;
    out->queue_capacity = (size_t)queue;
    out->max_body_size = (size_t)body;
    return 1;
}


/* 安全清理启动自检中的在线密钥、私钥、DEK 和明文缓冲区。 */
static void bootstrap_secret_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 校验布尔配置；仅接受 true/false，避免拼写错误被静默解释。 */
static int bootstrap_boolean(const char *value, int default_value, int *out)
{
    if (value == NULL) { *out = default_value; return 1; }
    if (strcmp(value, "true") == 0) { *out = 1; return 1; }
    if (strcmp(value, "false") == 0) { *out = 0; return 1; }
    return 0;
}

/* 初始化可选密钥服务并执行在线凭据、SM2 和 SM4-GCM 自检；失败时保持服务关闭。 */
static cis_status_t bootstrap_key_management(cis_bootstrap_runtime_t *runtime,
                                             cis_error_t *error)
{
    const char *enabled_text = cis_config_get(runtime->config, "crypto", "key_management_enabled");
    const char *provider_name = cis_config_get(runtime->config, "crypto", "provider");
    const char *key_storage_mode = cis_config_get(runtime->config, "crypto", "key_storage_mode");
    const char *credential_name = cis_config_get(runtime->config, "crypto", "online_protection_credential");
    const char *protection_key_id = cis_config_get(runtime->config, "crypto", "online_protection_key_id");
    const char *backup_directory = cis_config_get(runtime->config, "crypto", "key_backup_directory");
    int enabled = 0;
    cis_status_t status;
    uint8_t online_key_data[16] = {0};
    uint8_t nonce_data[CIS_CRYPTO_GCM_NONCE_SIZE] = {0};
    uint8_t ciphertext_data[32] = {0};
    uint8_t tag_data[CIS_CRYPTO_GCM_TAG_SIZE] = {0};
    uint8_t plaintext_data[32] = {0};
    uint8_t private_data[CIS_CRYPTO_SM2_PRIVATE_DER_MAX] = {0};
    uint8_t public_data[CIS_CRYPTO_SM2_PUBLIC_DER_MAX] = {0};
    uint8_t signature_data[CIS_CRYPTO_SM2_SIGNATURE_MAX] = {0};
    static const uint8_t selftest_message[] = "CIS-KEY-SELFTEST";
    static const uint8_t selftest_aad[] = "CIS-ONLINE-PROTECTOR-V1";
    cis_mut_bytes_t online_key = {online_key_data, sizeof(online_key_data), 0U};
    cis_mut_bytes_t nonce = {nonce_data, sizeof(nonce_data), 0U};
    cis_mut_bytes_t ciphertext = {ciphertext_data, sizeof(ciphertext_data), 0U};
    cis_mut_bytes_t tag = {tag_data, sizeof(tag_data), 0U};
    cis_mut_bytes_t plaintext = {plaintext_data, sizeof(plaintext_data), 0U};
    cis_crypto_key_spec_t spec = {CIS_CRYPTO_KEY_ALGORITHM_SM2, CIS_CRYPTO_KEY_USAGE_SIGN};
    cis_crypto_key_material_t material = {
        {private_data, sizeof(private_data), 0U},
        {public_data, sizeof(public_data), 0U}
    };
    cis_mut_bytes_t signature = {signature_data, sizeof(signature_data), 0U};
    cis_bytes_view_t message = {selftest_message, sizeof(selftest_message) - 1U};
    cis_bytes_view_t aad = {selftest_aad, sizeof(selftest_aad) - 1U};

    if (!bootstrap_boolean(enabled_text, 0, &enabled)) {
        bootstrap_error(error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.crypto.enabled_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (!enabled) return CIS_OK;
    if (key_storage_mode == NULL) key_storage_mode = "software";
    if (strcmp(key_storage_mode, "software") != 0 &&
        strcmp(key_storage_mode, "hardware") != 0) {
        bootstrap_error(error, CIS_ERR_INVALID_ARGUMENT,
                        "bootstrap.crypto.key_storage_mode_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (strcmp(key_storage_mode, "hardware") == 0) {
        bootstrap_error(error, CIS_ERR_UNSUPPORTED,
                        "bootstrap.crypto.hardware_provider_unavailable");
        return CIS_ERR_UNSUPPORTED;
    }
    if (provider_name == NULL) provider_name = "tongsuo";
    if (strcmp(provider_name, "tongsuo") != 0) {
        bootstrap_error(error, CIS_ERR_UNSUPPORTED, "bootstrap.crypto.provider_unsupported");
        return CIS_ERR_UNSUPPORTED;
    }
#ifndef CIS_WITH_TONGSUO
    bootstrap_error(error, CIS_ERR_UNSUPPORTED, "bootstrap.crypto.provider_unavailable");
    return CIS_ERR_UNSUPPORTED;
#else
    if (credential_name == NULL) credential_name = "cis-online-protection-key";
    if (protection_key_id == NULL) protection_key_id = "online-primary";
    if (backup_directory == NULL) backup_directory = "/var/lib/certservers/key-backups";
    status = cis_tongsuo_crypto_engine_init(&runtime->crypto_engine, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_systemd_credential_provider_init(
        &runtime->credential_provider, &runtime->online_protector,
        credential_name, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_online_protector_unlock(&runtime->online_protector, &online_key, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_random_bytes(&runtime->crypto_engine, &nonce, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_sm4_gcm_encrypt(
        &runtime->crypto_engine, (cis_bytes_view_t){online_key.data, online_key.len},
        (cis_bytes_view_t){nonce.data, nonce.len}, aad, message,
        &ciphertext, &tag, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_sm4_gcm_decrypt(
        &runtime->crypto_engine, (cis_bytes_view_t){online_key.data, online_key.len},
        (cis_bytes_view_t){nonce.data, nonce.len}, aad,
        (cis_bytes_view_t){ciphertext.data, ciphertext.len},
        (cis_bytes_view_t){tag.data, tag.len}, &plaintext, error);
    if (status != CIS_OK || plaintext.len != message.len ||
        memcmp(plaintext.data, message.data, message.len) != 0) {
        if (status == CIS_OK) status = CIS_ERR_INTEGRITY;
        bootstrap_error(error, status, "bootstrap.crypto.sm4_gcm_selftest_failed");
        goto cleanup;
    }
    status = cis_crypto_engine_generate_sm2(&runtime->crypto_engine, &spec, &material, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_sign_sm2(
        &runtime->crypto_engine, (cis_bytes_view_t){private_data, material.private_der.len},
        message, &signature, error);
    if (status != CIS_OK) goto cleanup;
    status = cis_crypto_engine_verify_sm2(
        &runtime->crypto_engine, (cis_bytes_view_t){public_data, material.public_der.len},
        message, (cis_bytes_view_t){signature.data, signature.len}, error);
    if (status != CIS_OK) goto cleanup;

    status = cis_filesystem_backup_storage_init(
        &runtime->backup_storage_provider, &runtime->backup_storage,
        backup_directory, error);
    if (status != CIS_OK) goto cleanup;
    runtime->key_service.crypto = &runtime->crypto_engine;
    runtime->key_service.online_protector = &runtime->online_protector;
    runtime->key_service.online_protection_key_id =
        (cis_str_view_t){protection_key_id, strlen(protection_key_id)};
    runtime->key_management_enabled = 1U;
    bootstrap_error(error, CIS_OK, "ok");
cleanup:
    cis_online_protector_lock(&runtime->online_protector);
    bootstrap_secret_wipe(online_key_data, sizeof(online_key_data));
    bootstrap_secret_wipe(private_data, sizeof(private_data));
    bootstrap_secret_wipe(public_data, sizeof(public_data));
    bootstrap_secret_wipe(signature_data, sizeof(signature_data));
    bootstrap_secret_wipe(nonce_data, sizeof(nonce_data));
    bootstrap_secret_wipe(ciphertext_data, sizeof(ciphertext_data));
    bootstrap_secret_wipe(tag_data, sizeof(tag_data));
    bootstrap_secret_wipe(plaintext_data, sizeof(plaintext_data));
    if (status != CIS_OK) {
        memset(&runtime->key_service, 0, sizeof(runtime->key_service));
        runtime->key_management_enabled = 0U;
        if (runtime->crypto_engine.destroy != NULL)
            runtime->crypto_engine.destroy(runtime->crypto_engine.context);
        memset(&runtime->crypto_engine, 0, sizeof(runtime->crypto_engine));
    }
    return status;
#endif
}

/* 创建配置、数据库、目录认证和认证应用服务；失败时按逆序回滚。 */
cis_status_t cis_bootstrap_runtime_create(
    const char *config_path, cis_bootstrap_runtime_t **out_runtime,
    cis_error_t *out_error)
{
    cis_bootstrap_runtime_t *runtime;
    cis_password_hash_config_t password_policy;
    char error_key[CIS_BOOTSTRAP_ERROR_KEY_MAX] = {0};
    size_t error_line = 0U;
    cis_status_t status;
    if (out_runtime != NULL) *out_runtime = NULL;
    if (config_path == NULL || config_path[0] == '\0' || out_runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.arguments.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    runtime = (cis_bootstrap_runtime_t *)calloc(1U, sizeof(*runtime));
    if (runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED, "bootstrap.allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    status = cis_config_create(&runtime->config);
    if (status != CIS_OK) goto failure;
    status = cis_config_load_file(runtime->config, config_path, &error_line);
    if (status != CIS_OK) {
        bootstrap_error(out_error, status, error_line != 0U
            ? "bootstrap.config.syntax_invalid" : "bootstrap.config.load_failed");
        goto failure;
    }
    memset(&password_policy, 0, sizeof(password_policy));
    status = cis_password_hash_config_load(runtime->config, &password_policy,
                                           error_key, sizeof(error_key));
    if (status != CIS_OK) {
        bootstrap_error(out_error, status, "bootstrap.password_policy.invalid");
        goto failure;
    }
    status = cis_runtime_database_open_from_config(runtime->config,
                                                    &runtime->database, out_error);
    if (status != CIS_OK) goto failure;
    if (cis_config_get(runtime->config, "ldap", "url") != NULL) {
        status = cis_directory_auth_service_create_from_config(
            runtime->database, runtime->config, &runtime->directory_auth, out_error);
        if (status != CIS_OK) goto failure;
    }
#ifdef CIS_WITH_TONGSUO
    status = cis_runtime_authentication_create(runtime->database, runtime->config,
        &password_policy, runtime->directory_auth, &runtime->authentication, out_error);
    if (status != CIS_OK) goto failure;
#endif
    status = bootstrap_key_management(runtime, out_error);
    if (status != CIS_OK) goto failure;
    if (!bootstrap_http_config(runtime->config, &runtime->http_config)) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.http_config.invalid");
        status = CIS_ERR_INVALID_ARGUMENT;
        goto failure;
    }
    /* Schema 版本就绪检查尚未接入，保持失败关闭，不提前宣告业务就绪。 */
    runtime->health.dependencies_ready = 0;
    bootstrap_error(out_error, CIS_OK, "ok");
    *out_runtime = runtime;
    return CIS_OK;
failure:
    (void)cis_bootstrap_runtime_destroy(runtime, NULL);
    if (out_error != NULL && out_error->code == CIS_OK)
        bootstrap_error(out_error, status, "bootstrap.initialization_failed");
    return status;
}

/* 按依赖逆序销毁认证、目录认证、数据库和配置对象。 */
cis_status_t cis_bootstrap_runtime_destroy(
    cis_bootstrap_runtime_t *runtime, cis_error_t *out_error)
{
    cis_status_t status;
    if (runtime == NULL) {
        bootstrap_error(out_error, CIS_ERR_INVALID_ARGUMENT, "bootstrap.handle.invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
#ifdef CIS_WITH_TONGSUO
    cis_runtime_authentication_destroy(runtime->authentication);
#endif
    runtime->authentication = NULL;
    cis_online_protector_lock(&runtime->online_protector);
    if (runtime->crypto_engine.destroy != NULL)
        runtime->crypto_engine.destroy(runtime->crypto_engine.context);
    memset(&runtime->crypto_engine, 0, sizeof(runtime->crypto_engine));
    memset(&runtime->key_service, 0, sizeof(runtime->key_service));
    cis_directory_auth_service_destroy(runtime->directory_auth);
    runtime->directory_auth = NULL;
    if (runtime->database != NULL) {
        status = cis_runtime_database_close(runtime->database, 30000U, out_error);
        if (status != CIS_OK) return status;
        runtime->database = NULL;
    }
    cis_config_destroy(runtime->config);
    runtime->config = NULL;
    memset(runtime, 0, sizeof(*runtime));
    free(runtime);
    bootstrap_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 返回运行时持有的 HTTP 配置借用指针。 */
const cis_http_server_config_t *cis_bootstrap_http_config(
    const cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : &runtime->http_config;
}

/* 返回运行时持有的健康状态借用指针。 */
const cis_api_health_state_t *cis_bootstrap_health_state(
    const cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : &runtime->health;
}

/* 返回运行时持有的认证服务集合；基础构建中该值为 NULL。 */
cis_runtime_authentication_t *cis_bootstrap_authentication(
    cis_bootstrap_runtime_t *runtime)
{
    return runtime == NULL ? NULL : runtime->authentication;
}

/* 返回已完成启动自检的密钥服务；未启用或自检失败时返回 NULL。 */
cis_key_service_t *cis_bootstrap_key_service(cis_bootstrap_runtime_t *runtime)
{
    return runtime != NULL && runtime->key_management_enabled != 0U
        ? &runtime->key_service : NULL;
}

/* 返回已初始化的密钥备份存储端口；未启用密钥服务时返回 NULL。 */
cis_key_backup_storage_t *cis_bootstrap_key_backup_storage(cis_bootstrap_runtime_t *runtime)
{
    return runtime != NULL && runtime->key_management_enabled != 0U
        ? &runtime->backup_storage : NULL;
}
