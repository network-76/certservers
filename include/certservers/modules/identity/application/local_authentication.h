/*
 * 中文接口说明：本地管理账号认证应用服务。
 * 本服务协调凭据 Repository、密码哈希模块和不透明主体句柄；不向调用方暴露主体 ID。
 * 服务初始化时生成随机虚拟凭据，用于未知登录名的等成本密码派生，降低账号枚举风险。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_APPLICATION_LOCAL_AUTHENTICATION_H
#define CERTSERVERS_MODULES_IDENTITY_APPLICATION_LOCAL_AUTHENTICATION_H

#include <stdint.h>
#include "certservers/modules/identity/principal.h"
#include "certservers/common/bytes.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_local_auth_service cis_local_auth_service_t;

/*
 * 创建本地账号认证服务。failure_threshold/lock_seconds 定义连续失败锁定策略。
 * 初始化会生成仅驻留内存的随机虚拟凭据；Tongsuo 密码 KDF 不可用时创建失败。
 */
cis_status_t cis_local_auth_service_create(
    cis_db_t *db, const cis_password_hash_config_t *password_policy,
    uint32_t failure_threshold, uint32_t lock_seconds,
    cis_local_auth_service_t **out_service, cis_error_t *out_error);

/* 销毁认证服务并清理虚拟凭据记录。 */
void cis_local_auth_service_destroy(cis_local_auth_service_t *service);

/* 按当前本地密码策略生成账号凭据哈希；明文密码只在本次调用期间驻留内存。 */
cis_status_t cis_local_auth_hash_password(
    cis_local_auth_service_t *service, cis_bytes_view_t password,
    char *out_hash, size_t hash_capacity, size_t *out_hash_length,
    cis_error_t *out_error);

/*
 * 验证本地管理账号密码。成功返回服务端创建的不透明主体句柄。
 * 用户名不存在、密码错误、账号禁用或处于锁定期统一返回 PERMISSION_DENIED。
 * 密码错误的失败计数会先提交，再返回认证失败。
 */
cis_status_t cis_local_authenticate(
    cis_local_auth_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_auth_principal_t **out_principal,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
