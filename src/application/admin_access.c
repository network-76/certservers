/*
 * 中文模块说明：管理员权限管理应用服务。
 * 每个写用例独立开启 READ COMMITTED 事务；授权检查、Repository 变更和成功审计
 * 在同一事务中完成。禁止从命令对象读取操作者身份，操作者只来自不透明会话句柄。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/application/admin_access.h"
#include "certservers/application/authorization.h"
#include "certservers/repository/audit.h"
#include "principal_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct cis_admin_access_service { cis_db_t *db; };

static void aa_error(cis_error_t *e,cis_status_t s,const char *k)
{
 if(!e)return;memset(e,0,sizeof(*e));e->code=s;(void)snprintf(e->message_key,sizeof(e->message_key),"%s",k);
}
/* 将操作映射到最小权限点，避免所有管理动作都复用宽泛权限。 */
static const char *aa_permission(cis_admin_access_operation_t op,const char **resource,const char **action)
{
 switch(op){
 case CIS_ADMIN_ACCESS_CREATE_LOCAL_ACCOUNT:case CIS_ADMIN_ACCESS_SET_ACCOUNT_STATUS:
  *resource="admin_account";*action="admin.account.manage";return "admin.account.manage";
 case CIS_ADMIN_ACCESS_SET_PRINCIPAL_ENABLED:
  *resource="auth_principal";*action="auth.principal.manage";return "auth.principal.manage";
 case CIS_ADMIN_ACCESS_CREATE_ROLE:case CIS_ADMIN_ACCESS_UPDATE_ROLE:case CIS_ADMIN_ACCESS_SET_ROLE_ENABLED:case CIS_ADMIN_ACCESS_SET_ROLE_PERMISSION:
  *resource="auth_role";*action="auth.role.manage";return "auth.role.manage";
 case CIS_ADMIN_ACCESS_ASSIGN_ROLE:case CIS_ADMIN_ACCESS_REVOKE_ROLE:
  *resource="auth_assignment";*action="auth.assignment.manage";return "auth.assignment.manage";
 default:return NULL;
 }
}
/* 记录成功管理操作；该事件必须与业务写入共享同一个事务。 */
static cis_status_t aa_append_audit(cis_db_txn_t *txn,uint64_t actor_id,
 const char *action,const char *object_type,uint64_t object_id,cis_error_t *e)
{
 struct timespec now;char actor[32],object[32];cis_audit_event_t event;uint64_t event_id=0U;
 if(clock_gettime(CLOCK_REALTIME,&now)!=0){aa_error(e,CIS_ERR_DEPENDENCY_UNAVAILABLE,"admin_access.clock_unavailable");return CIS_ERR_DEPENDENCY_UNAVAILABLE;}
 (void)snprintf(actor,sizeof(actor),"%llu",(unsigned long long)actor_id);
 (void)snprintf(object,sizeof(object),"%llu",(unsigned long long)object_id);
 memset(&event,0,sizeof(event));
 event.occurred_at_utc_ms=(cis_timestamp_t)now.tv_sec*1000+(cis_timestamp_t)(now.tv_nsec/1000000L);
 event.actor_type=CIS_AUDIT_ACTOR_USER;
 event.actor_id=(cis_str_view_t){actor,strlen(actor)};
 event.action_code=(cis_str_view_t){action,strlen(action)};
 event.object_type=(cis_str_view_t){object_type,strlen(object_type)};
 event.object_id=(cis_str_view_t){object,strlen(object)};
 event.result_code=CIS_AUDIT_RESULT_SUCCESS;
 return cis_audit_append_event(txn,&event,&event_id,e);
}
/* 创建服务包装对象；数据库连接池由运行时拥有。 */
cis_status_t cis_admin_access_service_create(cis_db_t *db,cis_admin_access_service_t **out,cis_error_t *e)
{
 cis_admin_access_service_t *s;if(out)*out=NULL;
 if(!db||!out){aa_error(e,CIS_ERR_INVALID_ARGUMENT,"admin_access.invalid_service_arguments");return CIS_ERR_INVALID_ARGUMENT;}
 s=(cis_admin_access_service_t*)calloc(1U,sizeof(*s));if(!s){aa_error(e,CIS_ERR_RESOURCE_EXHAUSTED,"admin_access.allocation_failed");return CIS_ERR_RESOURCE_EXHAUSTED;}
 s->db=db;*out=s;aa_error(e,CIS_OK,"ok");return CIS_OK;
}
/* 销毁服务包装对象，不关闭数据库连接池。 */
void cis_admin_access_service_destroy(cis_admin_access_service_t *s){if(s){memset(s,0,sizeof(*s));free(s);}}
/* 执行一项管理变更；授权、业务变更、成功审计严格原子提交。 */
cis_status_t cis_admin_access_execute(cis_admin_access_service_t *service,
 const cis_auth_principal_t *actor,const cis_admin_access_command_t *cmd,
 uint64_t *out_id,cis_error_t *e)
{
 const cis_db_txn_options_t options={0U,CIS_DB_ISOLATION_READ_COMMITTED};
 cis_db_txn_t *txn=NULL;cis_authz_scope_t scope={CIS_AUTH_SCOPE_GLOBAL,{NULL,0U}};
 cis_status_t st;uint64_t actor_id=0U,version=0U,result_id=0U;
 const char *permission,*resource=NULL,*action=NULL,*object_type="auth_role";
 const char *audit_action=NULL;
 if(out_id)*out_id=0U;
 if(!service||!actor||!cmd||!out_id){aa_error(e,CIS_ERR_INVALID_ARGUMENT,"admin_access.invalid_arguments");return CIS_ERR_INVALID_ARGUMENT;}
 permission=aa_permission(cmd->operation,&resource,&action);
 if(!permission){aa_error(e,CIS_ERR_INVALID_ARGUMENT,"admin_access.unsupported_operation");return CIS_ERR_INVALID_ARGUMENT;}
 st=cis_auth_principal_snapshot_internal(actor,&actor_id,&version,e);
 if(st!=CIS_OK)return st;
 (void)version;
 st=cis_db_txn_begin(service->db,&options,&txn,e);
 if(st==CIS_OK){uint8_t allowed=0U;st=cis_authz_check(txn,actor,(cis_str_view_t){permission,strlen(permission)},(cis_str_view_t){resource,strlen(resource)},&scope,&allowed,e);if(st==CIS_OK&&!allowed){aa_error(e,CIS_ERR_PERMISSION_DENIED,"admin_access.permission_denied");st=CIS_ERR_PERMISSION_DENIED;}}
 if(st!=CIS_OK)goto rollback;
 switch(cmd->operation){
 case CIS_ADMIN_ACCESS_CREATE_LOCAL_ACCOUNT:{
  cis_auth_principal_input_t input;
  input.type=CIS_AUTH_PRINCIPAL_LOCAL_ADMIN;
  input.identity_namespace=cmd->identity_namespace;
  input.external_subject_id=cmd->external_subject_id;
  input.display_name=cmd->display_name;
  if(input.identity_namespace.data==NULL)input.identity_namespace=(cis_str_view_t){"local",5U};
  st=cis_auth_repository_create_principal(txn,&input,&result_id,e);
  if(st==CIS_OK)st=cis_auth_repository_create_admin_account(txn,result_id,cmd->login_name,cmd->password_hash,e);
  object_type="admin_account";audit_action="admin.account.create";break;
 }
 case CIS_ADMIN_ACCESS_SET_ACCOUNT_STATUS:
  st=cis_auth_repository_set_admin_account_status(txn,cmd->principal_id,cmd->account_status,e);
  result_id=cmd->principal_id;object_type="admin_account";audit_action="admin.account.status.update";break;
 case CIS_ADMIN_ACCESS_SET_PRINCIPAL_ENABLED:
  st=cis_auth_repository_set_principal_enabled(txn,cmd->principal_id,cmd->enabled,e);
  result_id=cmd->principal_id;object_type="auth_principal";audit_action="auth.principal.status.update";break;
 case CIS_ADMIN_ACCESS_CREATE_ROLE:
  st=cis_auth_repository_create_role(txn,cmd->role_code,cmd->role_name,cmd->description,&result_id,e);
  object_type="auth_role";audit_action="auth.role.create";break;
 case CIS_ADMIN_ACCESS_UPDATE_ROLE:
  st=cis_auth_repository_update_role(txn,cmd->role_id,cmd->role_name,cmd->description,e);
  result_id=cmd->role_id;object_type="auth_role";audit_action="auth.role.update";break;
 case CIS_ADMIN_ACCESS_SET_ROLE_ENABLED:
  st=cis_auth_repository_set_role_enabled(txn,cmd->role_id,cmd->enabled,e);
  result_id=cmd->role_id;object_type="auth_role";audit_action="auth.role.status.update";break;
 case CIS_ADMIN_ACCESS_SET_ROLE_PERMISSION:
  st=cis_auth_repository_set_role_permission(txn,cmd->role_id,cmd->permission_id,cmd->enabled,e);
  result_id=cmd->role_id;object_type="auth_role";audit_action=cmd->enabled?"auth.role.permission.grant":"auth.role.permission.revoke";break;
 case CIS_ADMIN_ACCESS_ASSIGN_ROLE:
  st=cis_auth_repository_assign_role(txn,cmd->principal_id,cmd->role_id,cmd->scope_type,cmd->scope_object_id,e);
  result_id=cmd->principal_id;object_type="auth_assignment";audit_action="auth.assignment.create";break;
 case CIS_ADMIN_ACCESS_REVOKE_ROLE:
  st=cis_auth_repository_revoke_role(txn,cmd->principal_id,cmd->role_id,cmd->scope_type,cmd->scope_object_id,e);
  result_id=cmd->principal_id;object_type="auth_assignment";audit_action="auth.assignment.revoke";break;
 default:st=CIS_ERR_INVALID_ARGUMENT;break;
 }
 if(st!=CIS_OK)goto rollback;
 st=aa_append_audit(txn,actor_id,audit_action,object_type,result_id,e);
 if(st!=CIS_OK)goto rollback;
 st=cis_db_txn_commit(txn,e);
 if(st==CIS_OK){*out_id=result_id;aa_error(e,CIS_OK,"ok");}
 cis_db_txn_destroy(txn);return st;
rollback:
 if(txn){(void)cis_db_txn_rollback(txn,NULL);cis_db_txn_destroy(txn);}
 return st;
}
