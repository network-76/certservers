#include "certservers/modules/identity/password_hash.h"
#include "certservers/modules/identity/ports/password_hasher.h"

#include <stdio.h>
#include <string.h>


/* 清理敏感缓冲区；通过 volatile 写入避免编译器删除清理操作。 */
static void password_record_cleanse(void *buffer, size_t length)
{
    volatile unsigned char *bytes = (volatile unsigned char *)buffer;
    while (bytes != NULL && length > 0U) {
        *bytes++ = 0U;
        --length;
    }
}

/* 写入密码哈希记录模块的统一错误信息。 */
static void password_record_error(
    cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) {
        return;
    }
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 将二进制数据编码为小写十六进制，要求调用方预留两倍长度空间。 */
static void password_record_hex_encode(
    const uint8_t *input, size_t input_length, char *output)
{
    static const char digits[] = "0123456789abcdef";
    size_t index;

    for (index = 0U; index < input_length; ++index) {
        output[index * 2U] = digits[input[index] >> 4U];
        output[index * 2U + 1U] = digits[input[index] & 0x0fU];
    }
}

/* 将十六进制字符转换为数值；非法字符返回 -1。 */
static int password_record_hex_value(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    return -1;
}

/* 严格解码偶数长度的小写十六进制字段。 */
static int password_record_hex_decode(
    cis_str_view_t encoded, uint8_t *output, size_t capacity,
    size_t *out_length)
{
    size_t index;

    if (encoded.data == NULL || encoded.len == 0U ||
        (encoded.len % 2U) != 0U || encoded.len / 2U > capacity) {
        return 0;
    }
    for (index = 0U; index < encoded.len; index += 2U) {
        int high = password_record_hex_value(encoded.data[index]);
        int low = password_record_hex_value(encoded.data[index + 1U]);
        if (high < 0 || low < 0) {
            password_record_cleanse(output, capacity);
            return 0;
        }
        output[index / 2U] = (uint8_t)((high << 4) | low);
    }
    *out_length = encoded.len / 2U;
    return 1;
}

/* 从记录中依次提取以美元符号分隔的非空字段。 */
static int password_record_take_field(
    const char **cursor, size_t *remaining, cis_str_view_t *out_field)
{
    const char *separator;

    if (cursor == NULL || remaining == NULL || out_field == NULL ||
        *cursor == NULL || *remaining == 0U) {
        return 0;
    }
    separator = memchr(*cursor, '$', *remaining);
    if (separator == NULL || separator == *cursor) {
        return 0;
    }
    out_field->data = *cursor;
    out_field->len = (size_t)(separator - *cursor);
    *remaining -= out_field->len + 1U;
    *cursor = separator + 1;
    return 1;
}

/* 按十进制解析无符号 32 位整数，拒绝空值和溢出。 */
static int password_record_parse_uint(
    cis_str_view_t field, size_t *offset, uint32_t *out_value)
{
    uint32_t value = 0U;
    size_t start;

    if (field.data == NULL || offset == NULL || out_value == NULL) {
        return 0;
    }
    start = *offset;
    while (*offset < field.len &&
           field.data[*offset] >= '0' && field.data[*offset] <= '9') {
        uint32_t digit = (uint32_t)(field.data[*offset] - '0');
        if (value > (UINT32_MAX - digit) / 10U) {
            return 0;
        }
        value = value * 10U + digit;
        ++(*offset);
    }
    if (*offset == start) {
        return 0;
    }
    *out_value = value;
    return 1;
}

/* 检查参数字段当前位置是否为指定分隔符。 */
static int password_record_expect(
    cis_str_view_t field, size_t *offset, char expected)
{
    if (offset == NULL || *offset >= field.len ||
        field.data[*offset] != expected) {
        return 0;
    }
    ++(*offset);
    return 1;
}

/* 解析 Argon2id 的 m/t/p 参数字段并验证字段结束位置。 */
static int password_record_parse_argon_parameters(
    cis_str_view_t field, cis_password_hash_config_t *policy)
{
    size_t offset = 0U;

    if (field.len < 3U || memcmp(field.data, "m=", 2U) != 0) {
        return 0;
    }
    offset = 2U;
    if (!password_record_parse_uint(field, &offset,
            &policy->argon2id_memory_kib) ||
        !password_record_expect(field, &offset, ',') ||
        offset + 2U > field.len ||
        memcmp(field.data + offset, "t=", 2U) != 0) {
        return 0;
    }
    offset += 2U;
    if (!password_record_parse_uint(field, &offset,
            &policy->argon2id_iterations) ||
        !password_record_expect(field, &offset, ',') ||
        offset + 2U > field.len ||
        memcmp(field.data + offset, "p=", 2U) != 0) {
        return 0;
    }
    offset += 2U;
    return password_record_parse_uint(field, &offset,
               &policy->argon2id_parallelism) &&
           offset == field.len;
}

/* 解析 PBKDF2-HMAC-SM3 的迭代次数参数字段。 */
static int password_record_parse_pbkdf_parameters(
    cis_str_view_t field, cis_password_hash_config_t *policy)
{
    size_t offset = 2U;

    return field.len > 2U && memcmp(field.data, "i=", 2U) == 0 &&
        password_record_parse_uint(field, &offset,
            &policy->pbkdf2_sm3_iterations) &&
        offset == field.len;
}

/* 将自描述记录解析为算法参数、盐和派生摘要。 */
static cis_status_t password_record_parse(
    cis_str_view_t encoded,
    cis_password_hash_config_t *policy,
    uint8_t *salt, size_t salt_capacity, size_t *salt_length,
    uint8_t *hash, size_t hash_capacity, size_t *hash_length,
    cis_error_t *error)
{
    static const char prefix[] = "$cis$1$";
    const char *cursor;
    size_t remaining;
    cis_str_view_t algorithm, parameters, salt_field;
    cis_str_view_t hash_field;
    int valid = 0;

    if (encoded.data == NULL || encoded.len <= sizeof(prefix) - 1U ||
        encoded.len > 512U ||
        memcmp(encoded.data, prefix, sizeof(prefix) - 1U) != 0) {
        password_record_error(error, CIS_ERR_INTEGRITY,
                              "password_hash.record_format_invalid");
        return CIS_ERR_INTEGRITY;
    }
    cursor = encoded.data + sizeof(prefix) - 1U;
    remaining = encoded.len - (sizeof(prefix) - 1U);
    if (!password_record_take_field(&cursor, &remaining, &algorithm) ||
        !password_record_take_field(&cursor, &remaining, &parameters) ||
        !password_record_take_field(&cursor, &remaining, &salt_field) ||
        remaining == 0U || memchr(cursor, '$', remaining) != NULL) {
        password_record_error(error, CIS_ERR_INTEGRITY,
                              "password_hash.record_format_invalid");
        return CIS_ERR_INTEGRITY;
    }
    hash_field.data = cursor;
    hash_field.len = remaining;
    memset(policy, 0, sizeof(*policy));

    if (algorithm.len == 8U &&
        memcmp(algorithm.data, "argon2id", 8U) == 0) {
        policy->algorithm = CIS_PASSWORD_HASH_ARGON2ID;
        valid = password_record_parse_argon_parameters(parameters, policy);
    } else if (algorithm.len == 15U &&
               memcmp(algorithm.data, "pbkdf2-hmac-sm3", 15U) == 0) {
        policy->algorithm = CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3;
        valid = password_record_parse_pbkdf_parameters(parameters, policy);
    }
    if (!valid ||
        !password_record_hex_decode(salt_field, salt, salt_capacity,
                                    salt_length) ||
        !password_record_hex_decode(hash_field, hash, hash_capacity,
                                    hash_length)) {
        password_record_error(error, CIS_ERR_INTEGRITY,
                              "password_hash.record_parameters_invalid");
        return CIS_ERR_INTEGRITY;
    }
    if (policy->algorithm == CIS_PASSWORD_HASH_ARGON2ID) {
        policy->argon2id_salt_length = (uint32_t)*salt_length;
        policy->argon2id_hash_length = (uint32_t)*hash_length;
    } else {
        policy->pbkdf2_sm3_salt_length = (uint32_t)*salt_length;
        policy->pbkdf2_sm3_hash_length = (uint32_t)*hash_length;
    }
    return CIS_OK;
}

/* 判断记录参数是否与当前配置选定的算法和参数完全一致。 */
static int password_record_matches_policy(
    const cis_password_hash_config_t *stored,
    const cis_password_hash_config_t *current)
{
    if (stored->algorithm != current->algorithm) {
        return 0;
    }
    if (stored->algorithm == CIS_PASSWORD_HASH_ARGON2ID) {
        return stored->argon2id_memory_kib == current->argon2id_memory_kib &&
            stored->argon2id_iterations == current->argon2id_iterations &&
            stored->argon2id_parallelism == current->argon2id_parallelism &&
            stored->argon2id_salt_length == current->argon2id_salt_length &&
            stored->argon2id_hash_length == current->argon2id_hash_length;
    }
    return stored->pbkdf2_sm3_iterations == current->pbkdf2_sm3_iterations &&
        stored->pbkdf2_sm3_salt_length == current->pbkdf2_sm3_salt_length &&
        stored->pbkdf2_sm3_hash_length == current->pbkdf2_sm3_hash_length;
}

/* 创建带算法标识、参数、随机盐和派生摘要的可持久化记录。 */
cis_status_t cis_password_hash_record_create(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password,
    char *out_record,
    size_t record_capacity,
    size_t *out_record_length,
    cis_error_t *out_error)
{
    uint8_t salt[64] = {0};
    uint8_t hash[64] = {0};
    cis_mut_bytes_t salt_output = {salt, sizeof(salt), 0U};
    cis_mut_bytes_t hash_output = {hash, sizeof(hash), 0U};
    size_t offset = 0U;
    int written = -1;
    cis_status_t status;

    if (out_record_length != NULL) {
        *out_record_length = 0U;
    }
    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }
    if (policy == NULL || out_record == NULL || out_record_length == NULL ||
        record_capacity == 0U) {
        password_record_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                              "password_hash.record_create_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    out_record[0] = '\0';
    status = cis_password_hash_generate_salt(policy, &salt_output, out_error);
    if (status != CIS_OK) {
        goto cleanup;
    }
    status = cis_password_hash_derive(policy, password,
        (cis_bytes_view_t){salt, salt_output.len},
        &hash_output, out_error);
    if (status != CIS_OK) {
        goto cleanup;
    }

    if (policy->algorithm == CIS_PASSWORD_HASH_ARGON2ID) {
        written = snprintf(out_record, record_capacity,
            "$cis$1$argon2id$m=%u,t=%u,p=%u$",
            policy->argon2id_memory_kib, policy->argon2id_iterations,
            policy->argon2id_parallelism);
    } else if (policy->algorithm == CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3) {
        written = snprintf(out_record, record_capacity,
            "$cis$1$pbkdf2-hmac-sm3$i=%u$",
            policy->pbkdf2_sm3_iterations);
    }
    if (written < 0 || (size_t)written >= record_capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        password_record_error(out_error, status,
                              "password_hash.record_buffer_too_small");
        goto cleanup;
    }
    offset = (size_t)written;
    if (offset + salt_output.len * 2U + 1U +
        hash_output.len * 2U + 1U > record_capacity) {
        status = CIS_ERR_BUFFER_TOO_SMALL;
        password_record_error(out_error, status,
                              "password_hash.record_buffer_too_small");
        goto cleanup;
    }
    password_record_hex_encode(salt, salt_output.len, out_record + offset);
    offset += salt_output.len * 2U;
    out_record[offset++] = '$';
    password_record_hex_encode(hash, hash_output.len, out_record + offset);
    offset += hash_output.len * 2U;
    out_record[offset] = '\0';
    *out_record_length = offset;
    status = CIS_OK;

cleanup:
    password_record_cleanse(salt, sizeof(salt));
    password_record_cleanse(hash, sizeof(hash));
    if (status != CIS_OK && out_record != NULL && record_capacity > 0U) {
        password_record_cleanse(out_record, record_capacity);
        out_record[0] = '\0';
        *out_record_length = 0U;
    }
    return status;
}

/* 按记录自身算法参数验证密码，并判断成功后是否需要升级哈希。 */
cis_status_t cis_password_hash_record_verify(
    cis_str_view_t encoded_record,
    cis_bytes_view_t password,
    const cis_password_hash_config_t *current_policy,
    uint8_t *out_matches,
    uint8_t *out_needs_rehash,
    cis_error_t *out_error)
{
    cis_password_hash_config_t stored_policy;
    uint8_t salt[64] = {0};
    uint8_t expected_hash[64] = {0};
    uint8_t actual_hash[64] = {0};
    size_t salt_length = 0U;
    size_t expected_length = 0U;
    cis_mut_bytes_t actual_output = {
        actual_hash, sizeof(actual_hash), 0U
    };
    cis_status_t status;

    if (out_matches != NULL) {
        *out_matches = 0U;
    }
    if (out_needs_rehash != NULL) {
        *out_needs_rehash = 0U;
    }
    if (out_error != NULL) {
        memset(out_error, 0, sizeof(*out_error));
    }
    if (current_policy == NULL || out_matches == NULL ||
        out_needs_rehash == NULL ||
        (password.data == NULL && password.len != 0U)) {
        password_record_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                              "password_hash.record_verify_arguments_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = password_record_parse(encoded_record, &stored_policy,
        salt, sizeof(salt), &salt_length,
        expected_hash, sizeof(expected_hash), &expected_length, out_error);
    if (status != CIS_OK) {
        goto cleanup;
    }
    status = cis_password_hash_derive(&stored_policy, password,
        (cis_bytes_view_t){salt, salt_length},
        &actual_output, out_error);
    if (status != CIS_OK) {
        goto cleanup;
    }
    *out_matches = (uint8_t)cis_password_hash_equal(
        (cis_bytes_view_t){expected_hash, expected_length},
        (cis_bytes_view_t){actual_hash, actual_output.len});
    if (*out_matches != 0U) {
        *out_needs_rehash = (uint8_t)!password_record_matches_policy(
            &stored_policy, current_policy);
    }

cleanup:
    password_record_cleanse(salt, sizeof(salt));
    password_record_cleanse(expected_hash, sizeof(expected_hash));
    password_record_cleanse(actual_hash, sizeof(actual_hash));
    return status;
}
