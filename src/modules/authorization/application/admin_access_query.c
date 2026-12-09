/*
 * 中文模块说明：管理员权限管理只读查询应用服务。
 * 每个查询用例自行拥有 READ COMMITTED 事务；权限检查和只读 Repository 查询在同一事务内执行。
 */
#include "certservers/modules/authorization/application/admin_access_query.h"
#include "certservers/modules/authorization/application/authorization.h"
#include "admin_access_service_internal.h"
#include <stdio.h>
#include <string.h>

/* 设置查询应用服务稳定错误码。 */
static void aaq_error(cis_error_t *error, cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 开启查询事务并检查对应的全局管理权限。 */
static cis_status_t aaq_begin(cis_admin_access_service_t *service,
    const cis_auth_principal_t *actor, const char *permission,
    const char *resource, cis_db_txn_t **out_txn, cis_error_t *error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    const cis_authz_scope_t scope = {CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}};
    uint8_t allowed = 0U;
    cis_status_t status;
    if (out_txn != NULL) *out_txn = NULL;
    if (service == NULL || actor == NULL || out_txn == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_db_txn_begin(service->db, &options, out_txn, error);
    if (status == CIS_OK) {
        status = cis_authz_check(*out_txn, actor,
            (cis_str_view_t){permission, strlen(permission)},
            (cis_str_view_t){resource, strlen(resource)}, &scope, &allowed, error);
    }
    if (status == CIS_OK && allowed == 0U) {
        aaq_error(error, CIS_ERR_PERMISSION_DENIED, "admin_access_query.permission_denied");
        status = CIS_ERR_PERMISSION_DENIED;
    }
    if (status != CIS_OK && *out_txn != NULL) {
        (void)cis_db_txn_rollback(*out_txn, NULL);
        cis_db_txn_destroy(*out_txn);
        *out_txn = NULL;
    }
    return status;
}

/* 根据查询结果提交或回滚事务，并释放事务句柄。 */
static cis_status_t aaq_finish(cis_db_txn_t *txn, cis_status_t status,
                               cis_error_t *error)
{
    if (txn == NULL) return status;
    if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
    else (void)cis_db_txn_rollback(txn, NULL);
    cis_db_txn_destroy(txn);
    return status;
}

/* 校验分页参数并清空分页结果。 */
static int aaq_page_valid(const cis_admin_access_page_t *page,
                          cis_admin_access_page_result_t *result,
                          cis_error_t *error)
{
    if (result != NULL) memset(result, 0, sizeof(*result));
    if (page == NULL || result == NULL || page->page_size == 0U ||
        page->page_size > CIS_AUTH_MANAGEMENT_PAGE_MAX) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.invalid_page");
        return 0;
    }
    return 1;
}

/* 分页查询本地管理账号；事务同时保护授权检查和查询快照。 */
cis_status_t cis_admin_access_list_admin_accounts(
    cis_admin_access_service_t *service, const cis_auth_principal_t *actor,
    const cis_admin_access_page_t *page, cis_admin_account_callback_t callback,
    void *context, cis_admin_access_page_result_t *result, cis_error_t *error)
{
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (!aaq_page_valid(page, result, error)) return CIS_ERR_INVALID_ARGUMENT;
    if (callback == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.callback_missing");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = aaq_begin(service, actor, "admin.account.manage", "admin_account", &txn, error);
    if (status == CIS_OK)
        status = cis_auth_management_list_admin_accounts(txn, page->after_id,
            page->page_size, callback, context, &result->has_more,
            &result->next_after_id, error);
    return aaq_finish(txn, status, error);
}

/* 分页查询角色；事务同时保护授权检查和查询快照。 */
cis_status_t cis_admin_access_list_roles(
    cis_admin_access_service_t *service, const cis_auth_principal_t *actor,
    const cis_admin_access_page_t *page, cis_auth_role_record_callback_t callback,
    void *context, cis_admin_access_page_result_t *result, cis_error_t *error)
{
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (!aaq_page_valid(page, result, error)) return CIS_ERR_INVALID_ARGUMENT;
    if (callback == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.callback_missing");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = aaq_begin(service, actor, "auth.role.manage", "auth_role", &txn, error);
    if (status == CIS_OK)
        status = cis_auth_management_list_roles(txn, page->after_id,
            page->page_size, callback, context, &result->has_more,
            &result->next_after_id, error);
    return aaq_finish(txn, status, error);
}

/* 分页查询系统登记的权限点目录。 */
cis_status_t cis_admin_access_list_permissions(
    cis_admin_access_service_t *service, const cis_auth_principal_t *actor,
    const cis_admin_access_page_t *page,
    cis_auth_permission_record_callback_t callback, void *context,
    cis_admin_access_page_result_t *result, cis_error_t *error)
{
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (!aaq_page_valid(page, result, error)) return CIS_ERR_INVALID_ARGUMENT;
    if (callback == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.callback_missing");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = aaq_begin(service, actor, "auth.role.manage", "auth_role", &txn, error);
    if (status == CIS_OK)
        status = cis_auth_management_list_permissions(txn, page->after_id,
            page->page_size, callback, context, &result->has_more,
            &result->next_after_id, error);
    return aaq_finish(txn, status, error);
}

/* 查询指定角色的权限点集合。 */
cis_status_t cis_admin_access_list_role_permissions(
    cis_admin_access_service_t *service, const cis_auth_principal_t *actor,
    uint64_t role_id, cis_auth_permission_record_callback_t callback,
    void *context, cis_error_t *error)
{
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (role_id == 0U || callback == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.invalid_role");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = aaq_begin(service, actor, "auth.role.manage", "auth_role", &txn, error);
    if (status == CIS_OK)
        status = cis_auth_management_list_role_permissions(
            txn, role_id, callback, context, error);
    return aaq_finish(txn, status, error);
}

/* 分页查询主体角色分配；主体 ID 为零表示全量查询。 */
cis_status_t cis_admin_access_list_assignments(
    cis_admin_access_service_t *service, const cis_auth_principal_t *actor,
    const cis_admin_access_page_t *page,
    cis_auth_assignment_record_callback_t callback, void *context,
    cis_admin_access_page_result_t *result, cis_error_t *error)
{
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    if (!aaq_page_valid(page, result, error)) return CIS_ERR_INVALID_ARGUMENT;
    if (callback == NULL) {
        aaq_error(error, CIS_ERR_INVALID_ARGUMENT, "admin_access_query.callback_missing");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = aaq_begin(service, actor, "auth.assignment.manage",
                       "auth_assignment", &txn, error);
    if (status == CIS_OK)
        status = cis_auth_management_list_assignments(txn, page->principal_id,
            page->after_id, page->page_size, callback, context,
            &result->has_more, &result->next_after_id, error);
    return aaq_finish(txn, status, error);
}
