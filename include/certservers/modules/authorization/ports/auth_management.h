/*
 * 中文接口说明：管理员权限管理只读查询 Repository。
 * 所有查询借用调用方事务；回调中的字符串视图仅在回调期间有效。
 * 不返回密码哈希、会话令牌或数据库内部认证秘密。
 */
#ifndef CERTSERVERS_MODULES_AUTHORIZATION_PORTS_AUTH_MANAGEMENT_H
#define CERTSERVERS_MODULES_AUTHORIZATION_PORTS_AUTH_MANAGEMENT_H
#include <stdint.h>
#include "certservers/platform/database/db.h"
#ifdef __cplusplus
extern "C" {
#endif

#define CIS_AUTH_MANAGEMENT_PAGE_MAX 100U

typedef struct {
    uint64_t principal_id;
    cis_str_view_t login_name;
    cis_str_view_t display_name;
    uint8_t principal_enabled;
    uint8_t account_status;
    uint64_t failed_login_count;
    cis_str_view_t last_login_at;
} cis_admin_account_record_t;

typedef struct {
    uint64_t role_id;
    cis_str_view_t role_code;
    cis_str_view_t role_name;
    cis_str_view_t description;
    uint8_t is_builtin;
    uint8_t enabled;
    uint64_t permission_count;
} cis_auth_role_record_t;

typedef struct {
    uint64_t permission_id;
    cis_str_view_t permission_code;
    cis_str_view_t resource_type;
    cis_str_view_t action_code;
    cis_str_view_t description;
} cis_auth_permission_record_t;

typedef struct {
    uint64_t assignment_id;
    uint64_t principal_id;
    uint64_t role_id;
    cis_str_view_t role_code;
    cis_str_view_t role_name;
    uint8_t scope_type;
    cis_str_view_t scope_object_id;
    uint8_t enabled;
    cis_str_view_t valid_from;
    cis_str_view_t valid_until;
} cis_auth_assignment_record_t;

typedef cis_status_t (*cis_admin_account_callback_t)(
    const cis_admin_account_record_t *, void *, cis_error_t *);
typedef cis_status_t (*cis_auth_role_record_callback_t)(
    const cis_auth_role_record_t *, void *, cis_error_t *);
typedef cis_status_t (*cis_auth_permission_record_callback_t)(
    const cis_auth_permission_record_t *, void *, cis_error_t *);
typedef cis_status_t (*cis_auth_assignment_record_callback_t)(
    const cis_auth_assignment_record_t *, void *, cis_error_t *);

cis_status_t cis_auth_management_list_admin_accounts(
    cis_db_txn_t *, uint64_t after_principal_id, uint32_t page_size,
    cis_admin_account_callback_t, void *, uint8_t *, uint64_t *, cis_error_t *);
cis_status_t cis_auth_management_list_roles(
    cis_db_txn_t *, uint64_t after_role_id, uint32_t page_size,
    cis_auth_role_record_callback_t, void *, uint8_t *, uint64_t *, cis_error_t *);
cis_status_t cis_auth_management_list_permissions(
    cis_db_txn_t *, uint64_t after_permission_id, uint32_t page_size,
    cis_auth_permission_record_callback_t, void *, uint8_t *, uint64_t *, cis_error_t *);
cis_status_t cis_auth_management_list_role_permissions(
    cis_db_txn_t *, uint64_t role_id, cis_auth_permission_record_callback_t,
    void *, cis_error_t *);
cis_status_t cis_auth_management_list_assignments(
    cis_db_txn_t *, uint64_t principal_id, uint64_t after_assignment_id,
    uint32_t page_size, cis_auth_assignment_record_callback_t, void *,
    uint8_t *, uint64_t *, cis_error_t *);

#ifdef __cplusplus
}
#endif
#endif
