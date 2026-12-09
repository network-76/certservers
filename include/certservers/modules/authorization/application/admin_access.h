/*
 * 中文接口说明：管理员权限管理应用服务。
 * 所有写操作在 READ COMMITTED 事务内先执行请求主体授权，再修改业务数据并追加成功审计，
 * 业务写入与审计事件共同提交；失败时整体回滚。调用方只传入会话认证产生的主体句柄。
 */
#ifndef CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_ADMIN_ACCESS_H
#define CERTSERVERS_MODULES_AUTHORIZATION_APPLICATION_ADMIN_ACCESS_H
#include <stdint.h>
#include "certservers/modules/identity/principal.h"
#include "certservers/platform/database/db.h"
#include "certservers/repository/auth.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct cis_admin_access_service cis_admin_access_service_t;
typedef enum {
 CIS_ADMIN_ACCESS_CREATE_LOCAL_ACCOUNT=1,
 CIS_ADMIN_ACCESS_SET_ACCOUNT_STATUS=2,
 CIS_ADMIN_ACCESS_SET_PRINCIPAL_ENABLED=3,
 CIS_ADMIN_ACCESS_CREATE_ROLE=4,
 CIS_ADMIN_ACCESS_UPDATE_ROLE=5,
 CIS_ADMIN_ACCESS_SET_ROLE_ENABLED=6,
 CIS_ADMIN_ACCESS_SET_ROLE_PERMISSION=7,
 CIS_ADMIN_ACCESS_ASSIGN_ROLE=8,
 CIS_ADMIN_ACCESS_REVOKE_ROLE=9
} cis_admin_access_operation_t;
typedef struct {
 cis_admin_access_operation_t operation;
 uint64_t principal_id;
 uint64_t role_id;
 uint64_t permission_id;
 uint8_t enabled;
 uint8_t account_status;
 uint8_t scope_type;
 cis_str_view_t scope_object_id;
 cis_str_view_t identity_namespace;
 cis_str_view_t external_subject_id;
 cis_str_view_t display_name;
 cis_str_view_t login_name;
 cis_str_view_t password_hash;
 cis_str_view_t role_code;
 cis_str_view_t role_name;
 cis_str_view_t description;
} cis_admin_access_command_t;
cis_status_t cis_admin_access_service_create(cis_db_t *,cis_admin_access_service_t **,cis_error_t *);
void cis_admin_access_service_destroy(cis_admin_access_service_t *);
cis_status_t cis_admin_access_execute(cis_admin_access_service_t *,const cis_auth_principal_t *,const cis_admin_access_command_t *,uint64_t *,cis_error_t *);
#ifdef __cplusplus
}
#endif
#endif
