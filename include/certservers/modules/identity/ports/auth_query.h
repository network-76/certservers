/*
 * 中文接口说明：身份主体只读查询接口。
 * 查询结果中的字符串视图仅在回调执行期间有效，调用方需要长期保存时必须复制。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_QUERY_H
#define CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_QUERY_H

#include <stdint.h>
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_AUTH_QUERY_PAGE_MAX 100U

typedef struct {
    uint64_t id;
    uint8_t principal_type;
    cis_str_view_t identity_namespace;
    cis_str_view_t external_subject_id;
    cis_str_view_t display_name; /* NULL 字段表现为 data=NULL,len=0 */
    uint8_t enabled;
    uint64_t authz_version;
} cis_auth_principal_record_t;

/* 回调仅在当前数据库行有效期间执行；返回非 CIS_OK 可中止查询。 */
typedef struct {
    cis_str_view_t role_code;
    cis_str_view_t role_name;
    uint8_t scope_type;
    cis_str_view_t scope_object_id;
} cis_auth_role_assignment_record_t;

/* 角色分配回调中的字符串视图仅在回调期间有效。 */
typedef cis_status_t (*cis_auth_role_callback_t)(
    const cis_auth_role_assignment_record_t *record,
    void *user_data,
    cis_error_t *out_error);

typedef cis_status_t (*cis_auth_principal_callback_t)(
    const cis_auth_principal_record_t *record,
    void *user_data,
    cis_error_t *out_error);

/* 按主体 ID 读取单条记录；记录不存在返回 CIS_ERR_NOT_FOUND。 */
cis_status_t cis_auth_repository_get_principal(
    cis_db_txn_t *txn,
    uint64_t principal_id,
    cis_auth_principal_callback_t callback,
    void *user_data,
    cis_error_t *out_error);

/* 列出主体当前有效且启用的角色分配；不返回主体 ID 或权限内部主键。 */
cis_status_t cis_auth_repository_list_principal_roles(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_auth_role_callback_t callback, void *user_data,
    cis_error_t *out_error);

/* 在当前事务中锁定主体行并读取最新已提交状态，用于认证/会话撤销一致性。 */
cis_status_t cis_auth_repository_get_principal_for_update(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_auth_principal_callback_t callback, void *user_data,
    cis_error_t *out_error);

/*
 * 按主体 ID 升序分页。principal_type=0 表示全部类型；
 * enabled_filter=-1 表示全部，0/1 分别筛选禁用/启用主体。
 * after_id=0 从头开始；下一页使用上次返回的 next_id。
 */
cis_status_t cis_auth_repository_list_principals(
    cis_db_txn_t *txn,
    uint8_t principal_type,
    int8_t enabled_filter,
    uint64_t after_id,
    uint32_t page_size,
    cis_auth_principal_callback_t callback,
    void *user_data,
    uint8_t *out_has_more,
    uint64_t *out_next_id,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
