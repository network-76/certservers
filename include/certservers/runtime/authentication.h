/*
 * 中文接口说明：CIS 运行时认证服务集合。
 * 本模块统一拥有本地认证、会话、统一登录和审计查询服务；目录认证服务由启动层传入并由启动层拥有。
 */
#ifndef CERTSERVERS_RUNTIME_AUTHENTICATION_H
#define CERTSERVERS_RUNTIME_AUTHENTICATION_H
#include "certservers/common/error.h"
#include "certservers/common/status.h"
#include "certservers/platform/database/db.h"
#include "certservers/modules/identity/application/authentication.h"
#include "certservers/application/audit_query.h"
#include "certservers/modules/authorization/application/admin_access.h"
#include "certservers/modules/identity/password_hash_config.h"
#include "certservers/platform/config/config.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct cis_runtime_authentication cis_runtime_authentication_t;
/* 从配置创建认证服务集合；数据库和目录服务由调用方拥有。 */
cis_status_t cis_runtime_authentication_create(
    cis_db_t *db, const cis_config_t *config,
    const cis_password_hash_config_t *password_policy,
    cis_directory_auth_service_t *directory_service,
    cis_runtime_authentication_t **out_runtime, cis_error_t *out_error);
/* 释放统一登录、审计查询、会话和本地认证服务，按依赖逆序销毁。 */
void cis_runtime_authentication_destroy(cis_runtime_authentication_t *runtime);
/* 获取统一登录服务；返回的指针由运行时集合拥有。 */
cis_authentication_service_t *cis_runtime_authentication_login_service(
    cis_runtime_authentication_t *runtime);
/* 返回会话绝对有效期（秒）；运行时对象为空时返回 0。 */
uint32_t cis_runtime_authentication_session_absolute_seconds(
    const cis_runtime_authentication_t *runtime);
/* 获取底层数据库连接池；返回借用指针，不得关闭或销毁。 */
cis_db_t *cis_runtime_authentication_database(
    cis_runtime_authentication_t *runtime);
/* 获取会话服务；返回的指针由运行时集合拥有。 */
cis_auth_session_service_t *cis_runtime_authentication_session_service(
    cis_runtime_authentication_t *runtime);
/* 获取审计查询服务；返回的指针由运行时集合拥有。 */
cis_audit_query_service_t *cis_runtime_authentication_audit_service(
    cis_runtime_authentication_t *runtime);
/* 获取管理员权限管理服务；返回的指针由运行时集合拥有。 */
cis_admin_access_service_t *cis_runtime_authentication_admin_access_service(
    cis_runtime_authentication_t *runtime);
#ifdef __cplusplus
}
#endif
#endif
