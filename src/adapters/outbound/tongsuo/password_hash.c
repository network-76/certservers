#include "certservers/modules/identity/ports/password_hasher.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

/* 将密码派生模块错误写入统一错误对象，不暴露密码或盐内容。 */
static void password_hash_error(
    cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) {
        return;
    }
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 返回当前算法策略要求的盐长度和摘要长度。 */
static int password_hash_lengths(
    const cis_password_hash_config_t *policy,
    size_t *salt_length, size_t *hash_length)
{
    if (policy == NULL || salt_length == NULL || hash_length == NULL) {
        return 0;
    }
    if (policy->algorithm == CIS_PASSWORD_HASH_ARGON2ID) {
        *salt_length = policy->argon2id_salt_length;
        *hash_length = policy->argon2id_hash_length;
        return policy->argon2id_memory_kib >= 8192U &&
            policy->argon2id_memory_kib <= 1048576U &&
            policy->argon2id_iterations >= 1U &&
            policy->argon2id_iterations <= 10U &&
            policy->argon2id_parallelism >= 1U &&
            policy->argon2id_parallelism <= 16U &&
            policy->argon2id_memory_kib >= 8U * policy->argon2id_parallelism &&
            *salt_length >= 16U && *salt_length <= 64U &&
            *hash_length >= 32U && *hash_length <= 64U;
    }
    if (policy->algorithm == CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3) {
        *salt_length = policy->pbkdf2_sm3_salt_length;
        *hash_length = policy->pbkdf2_sm3_hash_length;
        return policy->pbkdf2_sm3_iterations >= 100000U &&
            policy->pbkdf2_sm3_iterations <= 10000000U &&
            *salt_length >= 16U && *salt_length <= 64U &&
            *hash_length >= 32U && *hash_length <= 64U;
    }
    return 0;
}

/* 使用 Tongsuo EVP_KDF 派生 Argon2id 摘要。 */
static cis_status_t password_hash_argon2id(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password, cis_bytes_view_t salt,
    uint8_t *output, size_t output_length,
    cis_error_t *error)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *context = NULL;
    unsigned int iterations = policy->argon2id_iterations;
    unsigned int memory_kib = policy->argon2id_memory_kib;
    unsigned int lanes = policy->argon2id_parallelism;
    unsigned int version = 0x13U;
    OSSL_PARAM parameters[7];
    size_t index = 0U;
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;

    kdf = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
    if (kdf == NULL) {
        password_hash_error(error, status, "password_hash.argon2id_unavailable");
        return status;
    }
    context = EVP_KDF_CTX_new(kdf);
    if (context == NULL) {
        status = CIS_ERR_RESOURCE_EXHAUSTED;
        password_hash_error(error, status, "password_hash.kdf_context_failed");
        goto cleanup;
    }

    parameters[index++] = OSSL_PARAM_construct_octet_string(
        "pass", (void *)password.data, password.len);
    parameters[index++] = OSSL_PARAM_construct_octet_string(
        "salt", (void *)salt.data, salt.len);
    parameters[index++] = OSSL_PARAM_construct_uint("iter", &iterations);
    parameters[index++] = OSSL_PARAM_construct_uint("memcost", &memory_kib);
    parameters[index++] = OSSL_PARAM_construct_uint("lanes", &lanes);
    parameters[index++] = OSSL_PARAM_construct_uint("version", &version);
    parameters[index] = OSSL_PARAM_construct_end();

    ERR_clear_error();
    if (EVP_KDF_derive(context, output, output_length, parameters) != 1) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        password_hash_error(error, status, "password_hash.argon2id_derive_failed");
        goto cleanup;
    }
    status = CIS_OK;

cleanup:
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(kdf);
    return status;
}

/* 使用 Tongsuo EVP_KDF 派生 PBKDF2-HMAC-SM3 摘要。 */
static cis_status_t password_hash_pbkdf2_sm3(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password, cis_bytes_view_t salt,
    uint8_t *output, size_t output_length,
    cis_error_t *error)
{
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *context = NULL;
    unsigned int iterations = policy->pbkdf2_sm3_iterations;
    char digest_name[] = "SM3";
    OSSL_PARAM parameters[5];
    cis_status_t status = CIS_ERR_DEPENDENCY_UNAVAILABLE;

    kdf = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
    if (kdf == NULL) {
        password_hash_error(error, status, "password_hash.pbkdf2_unavailable");
        return status;
    }
    context = EVP_KDF_CTX_new(kdf);
    if (context == NULL) {
        status = CIS_ERR_RESOURCE_EXHAUSTED;
        password_hash_error(error, status, "password_hash.kdf_context_failed");
        goto cleanup;
    }

    parameters[0] = OSSL_PARAM_construct_octet_string(
        "pass", (void *)password.data, password.len);
    parameters[1] = OSSL_PARAM_construct_octet_string(
        "salt", (void *)salt.data, salt.len);
    parameters[2] = OSSL_PARAM_construct_uint("iter", &iterations);
    parameters[3] = OSSL_PARAM_construct_utf8_string(
        "digest", digest_name, 0U);
    parameters[4] = OSSL_PARAM_construct_end();

    ERR_clear_error();
    if (EVP_KDF_derive(context, output, output_length, parameters) != 1) {
        status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
        password_hash_error(error, status, "password_hash.pbkdf2_derive_failed");
        goto cleanup;
    }
    status = CIS_OK;

cleanup:
    EVP_KDF_CTX_free(context);
    EVP_KDF_free(kdf);
    return status;
}

/* 生成与选定算法配置匹配的随机盐。 */
cis_status_t cis_password_hash_generate_salt(
    const cis_password_hash_config_t *policy,
    cis_mut_bytes_t *out_salt,
    cis_error_t *out_error)
{
    size_t salt_length = 0U;
    size_t hash_length = 0U;

    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }
    if (out_salt != NULL) {
        out_salt->len = 0U;
    }
    if (out_salt == NULL || out_salt->data == NULL ||
        !password_hash_lengths(policy, &salt_length, &hash_length) ||
        out_salt->capacity < salt_length || salt_length > (size_t)INT_MAX) {
        password_hash_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                            "password_hash.invalid_salt_buffer");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    (void)hash_length;
    if (RAND_bytes(out_salt->data, (int)salt_length) != 1) {
        OPENSSL_cleanse(out_salt->data, out_salt->capacity);
        out_salt->len = 0U;
        password_hash_error(out_error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                            "password_hash.random_generation_failed");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    out_salt->len = salt_length;
    return CIS_OK;
}

/* 校验输入缓冲区后，按选定算法执行密码派生。 */
cis_status_t cis_password_hash_derive(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password,
    cis_bytes_view_t salt,
    cis_mut_bytes_t *out_hash,
    cis_error_t *out_error)
{
    size_t salt_length = 0U;
    size_t hash_length = 0U;
    cis_status_t status;

    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }
    if (out_hash != NULL) {
        out_hash->len = 0U;
    }
    if (out_hash == NULL || out_hash->data == NULL ||
        (password.data == NULL && password.len != 0U) ||
        password.len == 0U || password.len > 1024U ||
        salt.data == NULL || out_hash->capacity == 0U ||
        !password_hash_lengths(policy, &salt_length, &hash_length) ||
        salt.len != salt_length || out_hash->capacity < hash_length) {
        password_hash_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                            "password_hash.invalid_derive_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    if (policy->algorithm == CIS_PASSWORD_HASH_ARGON2ID) {
        status = password_hash_argon2id(
            policy, password, salt, out_hash->data, hash_length, out_error);
    } else {
        status = password_hash_pbkdf2_sm3(
            policy, password, salt, out_hash->data, hash_length, out_error);
    }
    if (status != CIS_OK) {
        OPENSSL_cleanse(out_hash->data, out_hash->capacity);
        out_hash->len = 0U;
        return status;
    }
    out_hash->len = hash_length;
    return CIS_OK;
}

/* 使用常量时间比较等长密码派生摘要。 */
int cis_password_hash_equal(
    cis_bytes_view_t left, cis_bytes_view_t right)
{
    if (left.data == NULL || right.data == NULL ||
        left.len == 0U || left.len != right.len) {
        return 0;
    }
    return CRYPTO_memcmp(left.data, right.data, left.len) == 0;
}
