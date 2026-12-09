/*
 * 中文接口说明：身份与权限管理 Repository。
 * 本层只访问授权持久化数据；不执行认证、不创建会话、不代替业务授权检查。
 * 所有函数借用调用方事务，调用方负责把成功变更与审计事件原子提交。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_H
#define CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_H

#include <stdint.h>
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CIS_AUTH_PRINCIPAL_LOCAL_ADMIN = 1,
    CIS_AUTH_PRINCIPAL_DIRECTORY_USER = 2,
    CIS_AUTH_PRINCIPAL_INTERNAL_SERVICE = 3
} cis_auth_principal_type_t;

typedef struct {
    cis_auth_principal_type_t type;
    cis_str_view_t identity_namespace;
    cis_str_view_t external_subject_id;
    cis_str_view_t display_name; /* data=NULL means SQL NULL */
} cis_auth_principal_input_t;

/*
 * 首次管理员安全初始化：仅当数据库不存在任何本地管理账号或全局管理员分配时成功。
 * 本函数不提交事务；调用方必须在 READ COMMITTED 写事务中调用并负责提交。
 */
cis_status_t cis_auth_repository_bootstrap_first_admin(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *principal,
    cis_str_view_t login_name, cis_str_view_t password_hash,
    uint64_t *out_principal_id, cis_error_t *out_error);

/*
 * 目录人员首次成功认证时幂等取得主体 ID；唯一键冲突时返回既有主体，不修改启用状态。
 * 调用方仍须读取主体状态并检查 principal_type，禁止因此自动授予管理角色。
 */
cis_status_t cis_auth_repository_get_or_create_directory_principal(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *input,
    uint64_t *out_principal_id, cis_error_t *out_error);

/* 创建主体；内部服务主体仅允许受控服务端调用路径使用。 */
cis_status_t cis_auth_repository_create_principal(
    cis_db_txn_t *txn, const cis_auth_principal_input_t *input,
    uint64_t *out_principal_id, cis_error_t *out_error);

/* 启用或禁用主体；禁用会使后续授权检查立即拒绝。 */
cis_status_t cis_auth_repository_set_principal_enabled(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t enabled,
    cis_error_t *out_error);

/* 创建本地管理账号；password_hash 必须由认证模块生成，禁止传入明文密码。 */
cis_status_t cis_auth_repository_create_admin_account(
    cis_db_txn_t *txn, uint64_t principal_id, cis_str_view_t login_name,
    cis_str_view_t password_hash, cis_error_t *out_error);

/* 修改本地管理账号状态：1 正常、2 禁用、3 锁定。 */
cis_status_t cis_auth_repository_set_admin_account_status(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t account_status,
    cis_error_t *out_error);

/* 创建自定义角色；角色代码创建后不可修改，内置角色不允许通过此接口覆盖。 */
cis_status_t cis_auth_repository_create_role(
    cis_db_txn_t *txn, cis_str_view_t role_code, cis_str_view_t role_name,
    cis_str_view_t description, uint64_t *out_role_id,
    cis_error_t *out_error);

/* 修改自定义角色名称和说明；内置角色禁止修改。 */
cis_status_t cis_auth_repository_update_role(
    cis_db_txn_t *txn, uint64_t role_id, cis_str_view_t role_name,
    cis_str_view_t description, cis_error_t *out_error);

/* 启停角色；内置角色不可删除，停用操作仍须由应用服务审计和授权。 */
cis_status_t cis_auth_repository_set_role_enabled(
    cis_db_txn_t *txn, uint64_t role_id, uint8_t enabled,
    cis_error_t *out_error);

/* 显式增加或移除角色权限关联。 */
cis_status_t cis_auth_repository_set_role_permission(
    cis_db_txn_t *txn, uint64_t role_id, uint64_t permission_id,
    uint8_t enabled, cis_error_t *out_error);

/* 新增或更新主体角色分配。全局范围 object_id 必须为空字符串。 */
cis_status_t cis_auth_repository_assign_role(
    cis_db_txn_t *txn, uint64_t principal_id, uint64_t role_id,
    uint8_t scope_type, cis_str_view_t scope_object_id,
    cis_error_t *out_error);

/* 撤销指定主体、角色和范围的分配；不存在时返回 NOT_FOUND。 */
cis_status_t cis_auth_repository_revoke_role(
    cis_db_txn_t *txn, uint64_t principal_id, uint64_t role_id,
    uint8_t scope_type, cis_str_view_t scope_object_id,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
