#include "certservers/modules/identity/password_hash_config.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define CIS_ARGON2_MEMORY_MIN_KIB 8192U
#define CIS_ARGON2_MEMORY_MAX_KIB 1048576U
#define CIS_ARGON2_ITERATIONS_MIN 1U
#define CIS_ARGON2_ITERATIONS_MAX 10U
#define CIS_ARGON2_LANES_MIN 1U
#define CIS_ARGON2_LANES_MAX 16U
#define CIS_PBKDF2_ITERATIONS_MIN 100000U
#define CIS_PBKDF2_ITERATIONS_MAX 10000000U
#define CIS_PASSWORD_SALT_MIN 16U
#define CIS_PASSWORD_SALT_MAX 64U
#define CIS_PASSWORD_HASH_MIN 32U
#define CIS_PASSWORD_HASH_MAX 64U

/* 将首个错误配置项名称写入可选输出缓冲区。 */
static void cis_password_hash_set_error(
    char *output, size_t capacity, const char *key)
{
    if (output != NULL && capacity > 0U) {
        size_t length = strlen(key);
        if (length >= capacity) {
            length = capacity - 1U;
        }
        memcpy(output, key, length);
        output[length] = '\0';
    }
}

/* 解析十进制无符号整数，并检查指定的闭区间。 */
static int cis_password_hash_read_uint(
    const cis_config_t *config, const char *key,
    uint32_t minimum, uint32_t maximum, uint32_t *output)
{
    const char *value = cis_config_get(config, "password_hash", key);
    char *end = NULL;
    unsigned long parsed;

    if (value == NULL || *value == '\0' || *value == '-' || *value == '+') {
        return 0;
    }
    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno == ERANGE || end == value || *end != '\0' ||
        parsed < (unsigned long)minimum ||
        parsed > (unsigned long)maximum) {
        return 0;
    }
    *output = (uint32_t)parsed;
    return 1;
}

/* 校验 Argon2id 参数之间的内存与并行度约束。 */
static int cis_password_hash_validate_argon2id(
    const cis_config_t *config, cis_password_hash_config_t *output,
    char *error_key, size_t error_capacity)
{
    if (!cis_password_hash_read_uint(config, "argon2id_memory_kib",
            CIS_ARGON2_MEMORY_MIN_KIB, CIS_ARGON2_MEMORY_MAX_KIB,
            &output->argon2id_memory_kib)) {
        cis_password_hash_set_error(error_key, error_capacity, "argon2id_memory_kib");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "argon2id_iterations",
            CIS_ARGON2_ITERATIONS_MIN, CIS_ARGON2_ITERATIONS_MAX,
            &output->argon2id_iterations)) {
        cis_password_hash_set_error(error_key, error_capacity, "argon2id_iterations");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "argon2id_parallelism",
            CIS_ARGON2_LANES_MIN, CIS_ARGON2_LANES_MAX,
            &output->argon2id_parallelism) ||
        output->argon2id_memory_kib < 8U * output->argon2id_parallelism) {
        cis_password_hash_set_error(error_key, error_capacity, "argon2id_parallelism");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "argon2id_salt_length",
            CIS_PASSWORD_SALT_MIN, CIS_PASSWORD_SALT_MAX,
            &output->argon2id_salt_length)) {
        cis_password_hash_set_error(error_key, error_capacity, "argon2id_salt_length");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "argon2id_hash_length",
            CIS_PASSWORD_HASH_MIN, CIS_PASSWORD_HASH_MAX,
            &output->argon2id_hash_length)) {
        cis_password_hash_set_error(error_key, error_capacity, "argon2id_hash_length");
        return 0;
    }
    return 1;
}

/* 校验 PBKDF2-HMAC-SM3 的迭代次数、盐长度和派生摘要长度。 */
static int cis_password_hash_validate_pbkdf2(
    const cis_config_t *config, cis_password_hash_config_t *output,
    char *error_key, size_t error_capacity)
{
    if (!cis_password_hash_read_uint(config, "pbkdf2_sm3_iterations",
            CIS_PBKDF2_ITERATIONS_MIN, CIS_PBKDF2_ITERATIONS_MAX,
            &output->pbkdf2_sm3_iterations)) {
        cis_password_hash_set_error(error_key, error_capacity, "pbkdf2_sm3_iterations");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "pbkdf2_sm3_salt_length",
            CIS_PASSWORD_SALT_MIN, CIS_PASSWORD_SALT_MAX,
            &output->pbkdf2_sm3_salt_length)) {
        cis_password_hash_set_error(error_key, error_capacity, "pbkdf2_sm3_salt_length");
        return 0;
    }
    if (!cis_password_hash_read_uint(config, "pbkdf2_sm3_hash_length",
            CIS_PASSWORD_HASH_MIN, CIS_PASSWORD_HASH_MAX,
            &output->pbkdf2_sm3_hash_length)) {
        cis_password_hash_set_error(error_key, error_capacity, "pbkdf2_sm3_hash_length");
        return 0;
    }
    return 1;
}

/* 读取密码哈希算法标识和两套参数，任何一项不合法均失败关闭。 */
cis_status_t cis_password_hash_config_load(
    const cis_config_t *config,
    cis_password_hash_config_t *out_config,
    char *out_error_key,
    size_t error_key_capacity)
{
    const char *algorithm = NULL;
    cis_password_hash_config_t parsed = {0};

    if (out_error_key != NULL && error_key_capacity > 0U) {
        out_error_key[0] = '\0';
    }
    if (config == NULL || out_config == NULL) {
        return CIS_ERR_INVALID_ARGUMENT;
    }
    algorithm = cis_config_get(config, "password_hash", "algorithm");
    if (algorithm == NULL) {
        cis_password_hash_set_error(out_error_key, error_key_capacity, "algorithm");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (strcmp(algorithm, "argon2id") == 0) {
        parsed.algorithm = CIS_PASSWORD_HASH_ARGON2ID;
    } else if (strcmp(algorithm, "pbkdf2-hmac-sm3") == 0) {
        parsed.algorithm = CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3;
    } else {
        cis_password_hash_set_error(out_error_key, error_key_capacity, "algorithm");
        return CIS_ERR_UNSUPPORTED;
    }
    if (!cis_password_hash_validate_argon2id(
            config, &parsed, out_error_key, error_key_capacity) ||
        !cis_password_hash_validate_pbkdf2(
            config, &parsed, out_error_key, error_key_capacity)) {
        return CIS_ERR_INVALID_ARGUMENT;
    }
    *out_config = parsed;
    return CIS_OK;
}
