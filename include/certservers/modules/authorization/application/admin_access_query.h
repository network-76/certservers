/*
 * 中文接口说明：管理员权限管理只读查询应用服务。
 * 应用服务拥有查询事务，在同一 READ COMMITTED 事务内执行权限检查与 Repository 查询。
 * 回调只在本次调用期间有效；分页结果不包含密码哈希、会话令牌等认证秘密。
 */
#ifndef CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_ADMIN_ACCESS_QUERY_H
#define CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_ADMIN_ACCESS_QUERY_H
#include "certservers/modules/authorization/application/admin_access.h"
#include "certservers/modules/authorization/ports/auth_management.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t after_id;
    uint64_t principal_id;
    uint32_t page_size;
} cis_admin_access_page_t;

typedef struct {
    uint8_t has_more;
    uint64_t next_after_id;
} cis_admin_access_page_result_t;

/* 分页查询本地管理账号；要求 admin.account.manage 全局权限。 */
cis_status_t cis_admin_access_list_admin_accounts(
    cis_admin_access_service_t *, const cis_auth_principal_t *,
    const cis_admin_access_page_t *, cis_admin_account_callback_t, void *,
    cis_admin_access_page_result_t *, cis_error_t *);

/* 分页查询角色；要求 auth.role.manage 全局权限。 */
cis_status_t cis_admin_access_list_roles(
    cis_admin_access_service_t *, const cis_auth_principal_t *,
    const cis_admin_access_page_t *, cis_auth_role_record_callback_t, void *,
    cis_admin_access_page_result_t *, cis_error_t *);

/* 分页查询系统登记的权限点目录；要求 auth.role.manage 全局权限。 */
cis_status_t cis_admin_access_list_permissions(
    cis_admin_access_service_t *, const cis_auth_principal_t *,
    const cis_admin_access_page_t *, cis_auth_permission_record_callback_t,
    void *, cis_admin_access_page_result_t *, cis_error_t *);

/* 查询指定角色的权限点集合；要求 auth.role.manage 全局权限。 */
cis_status_t cis_admin_access_list_role_permissions(
    cis_admin_access_service_t *, const cis_auth_principal_t *, uint64_t role_id,
    cis_auth_permission_record_callback_t, void *, cis_error_t *);

/* 分页查询主体角色分配；要求 auth.assignment.manage 全局权限。 */
cis_status_t cis_admin_access_list_assignments(
    cis_admin_access_service_t *, const cis_auth_principal_t *,
    const cis_admin_access_page_t *, cis_auth_assignment_record_callback_t,
    void *, cis_admin_access_page_result_t *, cis_error_t *);

#ifdef __cplusplus
}
#endif
#endif
