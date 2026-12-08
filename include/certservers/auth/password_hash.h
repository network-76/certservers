/*
 * 中文接口说明：密码派生算法适配层。
 * 通过 Tongsuo 8.5.x EVP_KDF 调用标准 Argon2id 与 PBKDF2-HMAC-SM3。
 * 本接口不负责持久化编码、账号查询或密码策略升级。
 */
#ifndef CERTSERVERS_AUTH_PASSWORD_HASH_H
#define CERTSERVERS_AUTH_PASSWORD_HASH_H

#include <stddef.h>
#include <stdint.h>

#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/common/string.h"
#include "certservers/config/password_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 按策略选择的算法生成指定长度的密码学安全随机盐。 */
cis_status_t cis_password_hash_generate_salt(
    const cis_password_hash_config_t *policy,
    cis_mut_bytes_t *out_salt,
    cis_error_t *out_error);

/*
 * 根据 policy 中的 algorithm 及该算法参数派生密码摘要。
 * password 和 salt 为只读借用视图；out_hash 由调用方提供缓冲区。
 * 派生失败时会清理输出缓冲区，不返回部分结果。
 */
cis_status_t cis_password_hash_derive(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password,
    cis_bytes_view_t salt,
    cis_mut_bytes_t *out_hash,
    cis_error_t *out_error);


/*
 * 创建自描述密码哈希记录。
 * 格式：$cis$1$argon2id$m=...,t=...,p=...$salt_hex$hash_hex
 * 或：$cis$1$pbkdf2-hmac-sm3$i=...$salt_hex$hash_hex
 */
cis_status_t cis_password_hash_record_create(
    const cis_password_hash_config_t *policy,
    cis_bytes_view_t password,
    char *out_record,
    size_t record_capacity,
    size_t *out_record_length,
    cis_error_t *out_error);

/*
 * 按记录自身的算法和参数验证密码，不以当前配置覆盖历史参数。
 * 密码匹配时返回 out_matches=1；参数与当前策略不同则 out_needs_rehash=1。
 */
cis_status_t cis_password_hash_record_verify(
    cis_str_view_t encoded_record,
    cis_bytes_view_t password,
    const cis_password_hash_config_t *current_policy,
    uint8_t *out_matches,
    uint8_t *out_needs_rehash,
    cis_error_t *out_error);

/* 以常量时间比较两个等长摘要；长度不一致时直接返回不匹配。 */
int cis_password_hash_equal(
    cis_bytes_view_t left,
    cis_bytes_view_t right);

#ifdef __cplusplus
}
#endif

#endif
