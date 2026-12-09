/*
 * 中文接口说明：请求级业务授权事务入口。
 * 授权通过后返回仍持有主体行锁的写事务；业务操作及业务审计必须在该事务中完成。
 */
#ifndef CERTSERVERS_API_AUTHORIZATION_H
#define CERTSERVERS_API_AUTHORIZATION_H
#include "certservers/application/authorization.h"
#include "certservers/runtime/authentication.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 开始受保护操作：认证主体必须来自本次请求的会话验证，成功时返回可写事务。 */
cis_status_t cis_api_authorization_begin(
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    cis_db_txn_t **out_txn,
    cis_error_t *out_error);
/* 提交授权保护的业务事务并销毁事务对象；调用后事务句柄失效。 */
cis_status_t cis_api_authorization_commit(cis_db_txn_t *txn,
                                          cis_error_t *out_error);
/* 回滚授权保护的业务事务并销毁事务对象；调用后事务句柄失效。 */
void cis_api_authorization_rollback(cis_db_txn_t *txn);
#ifdef __cplusplus
}
#endif
#endif
