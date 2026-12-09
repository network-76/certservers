/*
 * 中文接口说明：本地密码哈希策略配置。
 * 配置只描述算法及参数；实际派生、验证和随机盐生成由认证密码模块实现。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASH_CONFIG_H
#define CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASH_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "certservers/platform/config/config.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CIS_PASSWORD_HASH_ARGON2ID = 1,
    CIS_PASSWORD_HASH_PBKDF2_HMAC_SM3 = 2
} cis_password_hash_algorithm_t;

typedef struct {
    cis_password_hash_algorithm_t algorithm;
    uint32_t argon2id_memory_kib;
    uint32_t argon2id_iterations;
    uint32_t argon2id_parallelism;
    uint32_t argon2id_salt_length;
    uint32_t argon2id_hash_length;
    uint32_t pbkdf2_sm3_iterations;
    uint32_t pbkdf2_sm3_salt_length;
    uint32_t pbkdf2_sm3_hash_length;
} cis_password_hash_config_t;

/*
 * 读取并校验 [password_hash]。
 * 所有参数均须显式配置；不合法、缺失或超出安全边界时拒绝启动。
 * out_error_key 可选返回首个错误配置项名称，不包含配置秘密。
 */
cis_status_t cis_password_hash_config_load(
    const cis_config_t *config,
    cis_password_hash_config_t *out_config,
    char *out_error_key,
    size_t error_key_capacity);

#ifdef __cplusplus
}
#endif

#endif
