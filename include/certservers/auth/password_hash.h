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

/* 以常量时间比较两个等长摘要；长度不一致时直接返回不匹配。 */
int cis_password_hash_equal(
    cis_bytes_view_t left,
    cis_bytes_view_t right);

#ifdef __cplusplus
}
#endif

#endif
