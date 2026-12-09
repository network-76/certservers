/*
 * 中文模块说明：管理员权限管理只读查询 Repository。
 * 所有查询借用调用方事务；回调字符串仅在回调期间有效，不读取密码哈希。
 */
#include "certservers/modules/authorization/ports/auth_management.h"
#include "certservers/platform/database/statement.h"
#include <stdio.h>
#include <string.h>

typedef enum { AM_ACCOUNT, AM_ROLE, AM_PERMISSION, AM_ASSIGNMENT } am_kind_t;
typedef union { cis_admin_account_callback_t account; cis_auth_role_record_callback_t role; cis_auth_permission_record_callback_t permission; cis_auth_assignment_record_callback_t assignment; } am_callback_t;
static void am_error(cis_error_t *e,cis_status_t s,const char *k){if(e){memset(e,0,sizeof(*e));e->code=s;(void)snprintf(e->message_key,sizeof(e->message_key),"%s",k);}}
static cis_status_t am_bind(cis_db_stmt_t *s,size_t i,uint64_t n,cis_error_t *e){cis_db_value_t v;memset(&v,0,sizeof(v));v.type=CIS_DB_VALUE_U64;v.as.u64=n;return cis_db_stmt_bind(s,i,&v,e);}
static cis_status_t am_num(cis_db_stmt_t *s,size_t i,uint64_t *o,cis_error_t *e){cis_db_value_t v;cis_status_t z=cis_db_stmt_column(s,i,&v,e);if(z!=CIS_OK)return z;if(v.type==CIS_DB_VALUE_U64)*o=v.as.u64;else if(v.type==CIS_DB_VALUE_I64&&v.as.i64>=0)*o=(uint64_t)v.as.i64;else{am_error(e,CIS_ERR_INTEGRITY,"auth_management.invalid_integer");return CIS_ERR_INTEGRITY;}return CIS_OK;}
static cis_status_t am_text(cis_db_stmt_t *s,size_t i,cis_str_view_t *o,cis_error_t *e){cis_db_value_t v;cis_status_t z=cis_db_stmt_column(s,i,&v,e);if(z!=CIS_OK)return z;if(v.type==CIS_DB_VALUE_NULL){o->data=NULL;o->len=0U;return CIS_OK;}if(v.type!=CIS_DB_VALUE_TEXT){am_error(e,CIS_ERR_INTEGRITY,"auth_management.invalid_text");return CIS_ERR_INTEGRITY;}*o=v.as.text;return CIS_OK;}
static cis_status_t am_emit(cis_db_stmt_t *s,am_kind_t k,am_callback_t cb,void *ctx,uint64_t *id,cis_error_t *e){
 cis_status_t z=CIS_OK;uint64_t a=0,b=0;
 if(k==AM_ACCOUNT){cis_admin_account_record_t r;memset(&r,0,sizeof(r));z=am_num(s,0,&r.principal_id,e);if(z==CIS_OK)z=am_text(s,1,&r.login_name,e);if(z==CIS_OK)z=am_text(s,2,&r.display_name,e);if(z==CIS_OK)z=am_num(s,3,&a,e);if(z==CIS_OK)z=am_num(s,4,&b,e);if(z==CIS_OK)z=am_num(s,5,&r.failed_login_count,e);if(z==CIS_OK)z=am_text(s,6,&r.last_login_at,e);if(z==CIS_OK&&(a>1U||b<1U||b>3U))z=CIS_ERR_INTEGRITY;r.principal_enabled=(uint8_t)a;r.account_status=(uint8_t)b;if(z==CIS_OK)z=cb.account(&r,ctx,e);if(id)*id=r.principal_id;
 }else if(k==AM_ROLE){cis_auth_role_record_t r;memset(&r,0,sizeof(r));z=am_num(s,0,&r.role_id,e);if(z==CIS_OK)z=am_text(s,1,&r.role_code,e);if(z==CIS_OK)z=am_text(s,2,&r.role_name,e);if(z==CIS_OK)z=am_text(s,3,&r.description,e);if(z==CIS_OK)z=am_num(s,4,&a,e);if(z==CIS_OK)z=am_num(s,5,&b,e);if(z==CIS_OK)z=am_num(s,6,&r.permission_count,e);if(z==CIS_OK&&(a>1U||b>1U))z=CIS_ERR_INTEGRITY;r.is_builtin=(uint8_t)a;r.enabled=(uint8_t)b;if(z==CIS_OK)z=cb.role(&r,ctx,e);if(id)*id=r.role_id;
 }else if(k==AM_PERMISSION){cis_auth_permission_record_t r;memset(&r,0,sizeof(r));z=am_num(s,0,&r.permission_id,e);if(z==CIS_OK)z=am_text(s,1,&r.permission_code,e);if(z==CIS_OK)z=am_text(s,2,&r.resource_type,e);if(z==CIS_OK)z=am_text(s,3,&r.action_code,e);if(z==CIS_OK)z=am_text(s,4,&r.description,e);if(z==CIS_OK)z=cb.permission(&r,ctx,e);if(id)*id=r.permission_id;
 }else{cis_auth_assignment_record_t r;memset(&r,0,sizeof(r));z=am_num(s,0,&r.assignment_id,e);if(z==CIS_OK)z=am_num(s,1,&r.principal_id,e);if(z==CIS_OK)z=am_num(s,2,&r.role_id,e);if(z==CIS_OK)z=am_text(s,3,&r.role_code,e);if(z==CIS_OK)z=am_text(s,4,&r.role_name,e);if(z==CIS_OK)z=am_num(s,5,&a,e);if(z==CIS_OK)z=am_text(s,6,&r.scope_object_id,e);if(z==CIS_OK)z=am_num(s,7,&b,e);if(z==CIS_OK)z=am_text(s,8,&r.valid_from,e);if(z==CIS_OK)z=am_text(s,9,&r.valid_until,e);if(z==CIS_OK&&(a<1U||a>3U||b>1U))z=CIS_ERR_INTEGRITY;r.scope_type=(uint8_t)a;r.enabled=(uint8_t)b;if(z==CIS_OK)z=cb.assignment(&r,ctx,e);if(id)*id=r.assignment_id;}
 if(z!=CIS_OK&&e&&e->code==CIS_OK)am_error(e,z,"auth_management.row_callback_failed");return z;
}
static cis_status_t am_page(cis_db_txn_t *t,const char *sql,am_kind_t k,uint64_t filter,uint64_t after,uint32_t page,int filter_on,am_callback_t cb,void *ctx,uint8_t *more,uint64_t *next,cis_error_t *e){
 cis_db_stmt_t *s=NULL;cis_db_fetch_result_t f=CIS_DB_FETCH_DONE;cis_status_t z;uint32_t n=0U;uint64_t last=0U;
 if(more)*more=0U;if(next)*next=0U;
 if(t==NULL||more==NULL||next==NULL||page==0U||page>CIS_AUTH_MANAGEMENT_PAGE_MAX||
    (k==AM_ACCOUNT&&cb.account==NULL)||(k==AM_ROLE&&cb.role==NULL)||
    (k==AM_PERMISSION&&cb.permission==NULL)||(k==AM_ASSIGNMENT&&cb.assignment==NULL)){am_error(e,CIS_ERR_INVALID_ARGUMENT,"auth_management.invalid_page_arguments");return CIS_ERR_INVALID_ARGUMENT;}
 z=cis_db_stmt_prepare(t,(cis_str_view_t){sql,strlen(sql)},&s,e);
 if(z==CIS_OK&&filter_on)z=am_bind(s,0U,filter,e);
 if(z==CIS_OK&&filter_on)z=am_bind(s,1U,after,e);
 if(z==CIS_OK&&!filter_on)z=am_bind(s,0U,after,e);
 if(z==CIS_OK)z=am_bind(s,filter_on?2U:1U,(uint64_t)page+1U,e);
 if(z==CIS_OK)z=cis_db_stmt_execute(s,e);
 while(z==CIS_OK){uint64_t id=0U;z=cis_db_stmt_fetch(s,&f,e);if(z!=CIS_OK||f==CIS_DB_FETCH_DONE)break;if(n==page){*more=1U;break;}z=am_emit(s,k,cb,ctx,&id,e);if(z==CIS_OK){last=id;n++;}}
 if(s)cis_db_stmt_destroy(s);if(z==CIS_OK&&n>0U)*next=last;return z;
}
/* 列出本地管理账号，不返回密码哈希、锁定凭据或会话令牌。 */
cis_status_t cis_auth_management_list_admin_accounts(cis_db_txn_t*t,uint64_t a,uint32_t p,cis_admin_account_callback_t c,void*x,uint8_t*m,uint64_t*n,cis_error_t*e){static const char q[]="SELECT p.id,a.login_name,p.display_name,p.enabled,a.account_status,a.failed_login_count,a.last_login_at FROM cis_admin_account a JOIN cis_auth_principal p ON p.id=a.principal_id WHERE p.principal_type=1 AND p.id>? ORDER BY p.id LIMIT ?";return am_page(t,q,AM_ACCOUNT,0,a,p,0,(am_callback_t){.account=c},x,m,n,e);}
/* 列出角色及其当前权限点数量。 */
cis_status_t cis_auth_management_list_roles(cis_db_txn_t*t,uint64_t a,uint32_t p,cis_auth_role_record_callback_t c,void*x,uint8_t*m,uint64_t*n,cis_error_t*e){static const char q[]="SELECT r.id,r.role_code,r.role_name,r.description,r.is_builtin,r.enabled,COUNT(rp.permission_id) FROM cis_auth_role r LEFT JOIN cis_auth_role_permission rp ON rp.role_id=r.id WHERE r.id>? GROUP BY r.id,r.role_code,r.role_name,r.description,r.is_builtin,r.enabled ORDER BY r.id LIMIT ?";return am_page(t,q,AM_ROLE,0,a,p,0,(am_callback_t){.role=c},x,m,n,e);}
/* 列出权限点目录。 */
cis_status_t cis_auth_management_list_permissions(cis_db_txn_t*t,uint64_t a,uint32_t p,cis_auth_permission_record_callback_t c,void*x,uint8_t*m,uint64_t*n,cis_error_t*e){static const char q[]="SELECT id,permission_code,resource_type,action_code,description FROM cis_auth_permission WHERE id>? ORDER BY id LIMIT ?";return am_page(t,q,AM_PERMISSION,0,a,p,0,(am_callback_t){.permission=c},x,m,n,e);}
/* 列出指定角色已分配的权限点。 */
cis_status_t cis_auth_management_list_role_permissions(cis_db_txn_t*t,uint64_t role,cis_auth_permission_record_callback_t cb,void*x,cis_error_t*e){static const char q[]="SELECT p.id,p.permission_code,p.resource_type,p.action_code,p.description FROM cis_auth_role_permission rp JOIN cis_auth_permission p ON p.id=rp.permission_id WHERE rp.role_id=? ORDER BY p.id";cis_db_stmt_t*s=NULL;cis_db_fetch_result_t f=CIS_DB_FETCH_DONE;cis_status_t z;uint32_t n=0U;if(!t||!role||!cb){am_error(e,CIS_ERR_INVALID_ARGUMENT,"auth_management.invalid_role_permission_query");return CIS_ERR_INVALID_ARGUMENT;}z=cis_db_stmt_prepare(t,(cis_str_view_t){q,sizeof(q)-1U},&s,e);if(z==CIS_OK)z=am_bind(s,0U,role,e);if(z==CIS_OK)z=cis_db_stmt_execute(s,e);while(z==CIS_OK){z=cis_db_stmt_fetch(s,&f,e);if(z!=CIS_OK||f==CIS_DB_FETCH_DONE)break;if(++n>1024U){z=CIS_ERR_RESOURCE_EXHAUSTED;break;}z=am_emit(s,AM_PERMISSION,(am_callback_t){.permission=cb},x,NULL,e);}if(s)cis_db_stmt_destroy(s);return z;}
/* 列出主体角色分配；主体 ID 为零表示全量查询。 */
cis_status_t cis_auth_management_list_assignments(cis_db_txn_t*t,uint64_t principal,uint64_t after,uint32_t page,cis_auth_assignment_record_callback_t cb,void*x,uint8_t*more,uint64_t*next,cis_error_t*e){static const char q[]="SELECT pr.id,pr.principal_id,pr.role_id,r.role_code,r.role_name,pr.scope_type,pr.scope_object_id,pr.enabled,pr.valid_from,pr.valid_until FROM cis_auth_principal_role pr JOIN cis_auth_role r ON r.id=pr.role_id WHERE (?=0 OR pr.principal_id=?) AND pr.id>? ORDER BY pr.id LIMIT ?";cis_db_stmt_t*s=NULL;cis_db_fetch_result_t f=CIS_DB_FETCH_DONE;cis_status_t z;uint32_t n=0U;uint64_t last=0U;if(more)*more=0U;if(next)*next=0U;if(!t||!cb||!more||!next||page==0U||page>CIS_AUTH_MANAGEMENT_PAGE_MAX){am_error(e,CIS_ERR_INVALID_ARGUMENT,"auth_management.invalid_assignment_query");return CIS_ERR_INVALID_ARGUMENT;}z=cis_db_stmt_prepare(t,(cis_str_view_t){q,sizeof(q)-1U},&s,e);if(z==CIS_OK)z=am_bind(s,0U,principal,e);if(z==CIS_OK)z=am_bind(s,1U,principal,e);if(z==CIS_OK)z=am_bind(s,2U,after,e);if(z==CIS_OK)z=am_bind(s,3U,(uint64_t)page+1U,e);if(z==CIS_OK)z=cis_db_stmt_execute(s,e);while(z==CIS_OK){uint64_t id=0U;z=cis_db_stmt_fetch(s,&f,e);if(z!=CIS_OK||f==CIS_DB_FETCH_DONE)break;if(n==page){*more=1U;break;}z=am_emit(s,AM_ASSIGNMENT,(am_callback_t){.assignment=cb},x,&id,e);if(z==CIS_OK){last=id;n++;}}if(s)cis_db_stmt_destroy(s);if(z==CIS_OK&&n>0U)*next=last;return z;}
