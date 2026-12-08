/*
 * 中文接口说明：审计查询应用服务。
 * 本层执行 audit.event.read 授权、游标查询、结果深拷贝及查询访问审计；只返回自有内存对象。
 */
#ifndef CERTSERVERS_APPLICATION_AUDIT_QUERY_H
#define CERTSERVERS_APPLICATION_AUDIT_QUERY_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/auth/principal.h"
#include "certservers/common/types.h"
#include "certservers/db/db.h"
#include "certservers/repository/audit.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_audit_query_service cis_audit_query_service_t;

typedef struct {
    uint64_t event_id;
    cis_timestamp_t occurred_at_utc_ms;
    cis_audit_actor_type_t actor_type;
    cis_audit_result_t result_code;
    char actor_id[CIS_AUDIT_ACTOR_ID_MAX + 1U];
    char action_code[CIS_AUDIT_ACTION_CODE_MAX + 1U];
    char object_type[CIS_AUDIT_OBJECT_TYPE_MAX + 1U];
    char object_id[CIS_AUDIT_OBJECT_ID_MAX + 1U];
    char source_address[CIS_AUDIT_SOURCE_ADDRESS_MAX + 1U];
    char request_id[CIS_AUDIT_REQUEST_ID_MAX + 1U];
    char correlation_id[CIS_AUDIT_CORRELATION_ID_MAX + 1U];
    char *metadata_json;
    size_t metadata_length;
} cis_audit_query_item_t;

typedef struct {
    cis_audit_query_item_t *items;
    size_t count;
    uint8_t has_more;
    cis_timestamp_t next_utc_ms;
    uint64_t next_event_id;
} cis_audit_query_result_t;

typedef struct {
    cis_str_view_t source_address;
    cis_str_view_t request_id;
    cis_str_view_t correlation_id;
} cis_audit_query_context_t;

/* 创建审计查询服务；数据库连接池由上层进程管理。 */
cis_status_t cis_audit_query_service_create(
    cis_db_t *db, cis_audit_query_service_t **out_service,
    cis_error_t *out_error);

/* 销毁服务包装对象，不关闭数据库连接池。 */
void cis_audit_query_service_destroy(cis_audit_query_service_t *service);

/*
 * 查询审计事件。仅具有 audit.event.read 权限的主体可读取。
 * out_result 必须先零初始化；复用已有结果前先调用 result_destroy。
 * 成功结果为自有内存；查询成功访问事件写入失败时清空结果并失败返回。
 */
cis_status_t cis_audit_query_execute(
    cis_audit_query_service_t *service,
    const cis_auth_principal_t *principal,
    const cis_audit_query_filter_t *filter,
    const cis_audit_query_context_t *context,
    cis_audit_query_result_t *out_result,
    cis_error_t *out_error);

/* 释放查询结果及所有动态 metadata JSON；允许传入 NULL。 */
void cis_audit_query_result_destroy(cis_audit_query_result_t *result);

#ifdef __cplusplus
}
#endif
#endif
