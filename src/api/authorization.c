/*
 * 中文模块说明：管理 API 请求级授权事务中间件。
 * 每个业务路由以当前请求认证产生的不透明主体句柄调用 begin；
 * 成功后必须在返回事务中完成业务操作、业务审计并统一提交。
 */
#include "certservers/api/authorization.h"
#include <stdio.h>
#include <string.h>

/* 设置中间件稳定错误键。 */
static void api_authz_error(cis_error_t *error, cis_status_t status,
                            const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 开始 READ COMMITTED 写事务并执行授权检查；失败时自动回滚释放。 */
cis_status_t cis_api_authorization_begin(
    cis_runtime_authentication_t *runtime,
    const cis_auth_principal_t *principal,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    cis_db_txn_t **out_txn,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    uint8_t allowed = 0U;
    cis_status_t status;
    if (out_txn != NULL) *out_txn = NULL;
    if (runtime == NULL || principal == NULL || out_txn == NULL) {
        api_authz_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "api.authorization.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_txn_begin(
        cis_runtime_authentication_database(runtime), &options, &txn, out_error);
    if (status == CIS_OK)
        status = cis_authz_check(txn, principal, permission_code,
                                 resource_type, scope, &allowed, out_error);
    if (status != CIS_OK || allowed == 0U) {
        if (txn != NULL) {
            (void)cis_db_txn_rollback(txn, NULL);
            cis_db_txn_destroy(txn);
        }
        if (status == CIS_OK) {
            api_authz_error(out_error, CIS_ERR_PERMISSION_DENIED,
                            "api.authorization.permission_denied");
            return CIS_ERR_PERMISSION_DENIED;
        }
        return status;
    }
    *out_txn = txn;
    api_authz_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 提交授权事务并销毁句柄；提交失败时销毁操作会尽力回滚。 */
cis_status_t cis_api_authorization_commit(cis_db_txn_t *txn,
                                          cis_error_t *out_error)
{
    cis_status_t status;
    if (txn == NULL) {
        api_authz_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "api.authorization.invalid_commit");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_txn_commit(txn, out_error);
    cis_db_txn_destroy(txn);
    return status;
}

/* 回滚授权事务并销毁句柄；允许传入 NULL。 */
void cis_api_authorization_rollback(cis_db_txn_t *txn)
{
    if (txn == NULL) return;
    (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
}
