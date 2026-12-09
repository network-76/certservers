/*
 * 中文接口说明：统一授权应用接口。
 * 调用方必须传入服务端认证模块签发的不透明主体句柄，并使用业务操作自己的可写事务。
 * 本函数不拥有事务；授权检查成功后，调用方必须在同一事务中完成受保护操作并提交/回滚。
 */
#ifndef CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_AUTHORIZATION_H
#define CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_AUTHORIZATION_H

#include "certservers/modules/identity/principal.h"
#include "certservers/repository/authorization.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 检查主体是否拥有权限及指定对象范围。
 * 返回 CIS_OK 且 out_allowed=0 表示明确拒绝；
 * 句柄失效、主体禁用或 authz_version 不一致返回 CIS_ERR_INVALID_STATE。
 * 必须使用可写事务，主体行锁保持至调用方结束事务。
 */
cis_status_t cis_authz_check(
    cis_db_txn_t *txn,
    const cis_auth_principal_t *principal,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    uint8_t *out_allowed,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_AUTHORIZATION_H */
