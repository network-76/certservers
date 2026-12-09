/*
 * 中文模块说明：统一授权应用服务。
 * 通过主体行锁和授权版本比较，将权限判定与后续业务操作串行化。
 * 事务由调用方拥有；本服务不提交、不回滚，也不释放调用方事务。
 */
#include "certservers/modules/authorization/application/authorization.h"
#include "principal_internal.h"

#include <stdio.h>
#include <string.h>

/* 设置稳定错误消息键，不向 API 层暴露数据库细节。 */
static void authz_app_error(cis_error_t *error, cis_status_t status,
                            const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 在获取数据库行锁前完成输入校验，避免无效请求持有主体锁。 */
static int authz_app_valid_text(cis_str_view_t value, size_t maximum)
{
    return value.data != NULL && value.len > 0U &&
           value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 校验权限请求格式；对象范围必须与范围类型保持一致。 */
static int authz_app_valid_request(cis_str_view_t permission_code,
                                   cis_str_view_t resource_type,
                                   const cis_authz_scope_t *scope)
{
    if (!authz_app_valid_text(permission_code, 96U) ||
        !authz_app_valid_text(resource_type, 64U) || scope == NULL ||
        scope->type < CIS_AUTH_SCOPE_GLOBAL ||
        scope->type > CIS_AUTH_SCOPE_DIRECTORY_GROUP)
        return 0;
    if (scope->type == CIS_AUTH_SCOPE_GLOBAL)
        return scope->object_id.data == NULL && scope->object_id.len == 0U;
    return authz_app_valid_text(scope->object_id, 128U);
}

/*
 * 使用可信句柄执行授权检查。
 * 先锁定主体当前记录并校验 authz_version，再读取角色/权限/范围；
 * 管理端授权变更在递增同一主体版本时会等待该锁，直到业务事务结束。
 */
cis_status_t cis_authz_check(
    cis_db_txn_t *txn,
    const cis_auth_principal_t *principal,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    uint8_t *out_allowed,
    cis_error_t *out_error)
{
    uint64_t principal_id = 0U;
    uint64_t expected_version = 0U;
    cis_status_t status;

    if (out_allowed != NULL) *out_allowed = 0U;
    if (txn == NULL || principal == NULL || out_allowed == NULL ||
        !authz_app_valid_request(permission_code, resource_type, scope)) {
        authz_app_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "authz.invalid_application_check_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    authz_app_error(out_error, CIS_OK, "ok");
    if (cis_db_txn_get_isolation_level(txn) !=
            CIS_DB_ISOLATION_READ_COMMITTED ||
        cis_db_txn_is_read_only(txn) != 0U) {
        authz_app_error(out_error, CIS_ERR_INVALID_STATE,
                        "authz.read_committed_transaction_required");
        return CIS_ERR_INVALID_STATE;
    }
    status = cis_auth_principal_snapshot_internal(
        principal, &principal_id, &expected_version, out_error);
    if (status != CIS_OK) return status;

    status = cis_authz_repository_lock_principal(
        txn, principal_id, expected_version, out_error);
    if (status != CIS_OK) return status;

    status = cis_authz_repository_check(
        txn, principal_id, permission_code, resource_type, scope,
        out_allowed, out_error);
    if (status != CIS_OK) *out_allowed = 0U;
    return status;
}
