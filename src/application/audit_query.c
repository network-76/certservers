/*
 * 中文模块说明：审计查询应用服务。
 * 本层统一执行权限检查、游标查询、Repository 视图深拷贝和访问审计。
 * 授权检查需要锁定主体行，因此查询事务为 READ COMMITTED 可写事务，但查询阶段只执行读取。
 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/application/audit_query.h"

#include "certservers/application/authorization.h"
#include "certservers/modules/audit/ports/audit.h"
#include "principal_internal.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define AUDIT_QUERY_PERMISSION "audit.event.read"
#define AUDIT_QUERY_RESOURCE "audit_event"
#define AUDIT_QUERY_METADATA_CAPACITY 256U

struct cis_audit_query_service {
    cis_db_t *db;
};

typedef struct {
    cis_audit_query_result_t *result;
    size_t capacity;
} audit_query_collector_t;

/* 设置审计查询应用服务错误码和稳定消息键。 */
static void audit_query_error(cis_error_t *error, cis_status_t status,
                              const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验可选字符串视图，拒绝空字符串、内嵌 NUL 和超长内容。 */
static int audit_query_valid_text(cis_str_view_t value, size_t maximum)
{
    if (value.data == NULL) return value.len == 0U;
    return value.len > 0U && value.len <= maximum &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 查询前校验所有过滤参数，避免无效请求持有主体锁。 */
static int audit_query_valid_filter(const cis_audit_query_filter_t *filter)
{
    if (filter == NULL || filter->page_size == 0U ||
        filter->page_size > CIS_AUDIT_QUERY_PAGE_MAX ||
        filter->from_utc_ms < 0 || filter->to_utc_ms < 0 ||
        (filter->from_utc_ms != 0 && filter->to_utc_ms != 0 &&
         filter->from_utc_ms > filter->to_utc_ms) ||
        (filter->actor_type != 0 &&
         (filter->actor_type < CIS_AUDIT_ACTOR_USER ||
          filter->actor_type > CIS_AUDIT_ACTOR_INTERNAL_SERVICE)) ||
        (filter->result_code != 0 &&
         (filter->result_code < CIS_AUDIT_RESULT_SUCCESS ||
          filter->result_code > CIS_AUDIT_RESULT_DENIED)) ||
        ((filter->before_utc_ms == 0) != (filter->before_event_id == 0U)) ||
        filter->before_utc_ms < 0 ||
        !audit_query_valid_text(filter->actor_id, CIS_AUDIT_ACTOR_ID_MAX) ||
        !audit_query_valid_text(filter->action_code, CIS_AUDIT_ACTION_CODE_MAX) ||
        !audit_query_valid_text(filter->object_type, CIS_AUDIT_OBJECT_TYPE_MAX) ||
        !audit_query_valid_text(filter->object_id, CIS_AUDIT_OBJECT_ID_MAX))
        return 0;
    return 1;
}

/* 校验调用上下文中用于审计追踪的来源地址和请求关联标识。 */
static int audit_query_valid_context(const cis_audit_query_context_t *context)
{
    if (context == NULL) return 1;
    return audit_query_valid_text(context->source_address,
                                  CIS_AUDIT_SOURCE_ADDRESS_MAX) &&
           audit_query_valid_text(context->request_id,
                                  CIS_AUDIT_REQUEST_ID_MAX) &&
           audit_query_valid_text(context->correlation_id,
                                  CIS_AUDIT_CORRELATION_ID_MAX);
}

/* 将 Repository 回调视图复制到响应固定缓冲区，不保留数据库底层指针。 */
static cis_status_t audit_query_copy_text(char *destination, size_t capacity,
                                          cis_str_view_t source)
{
    if (destination == NULL || capacity == 0U ||
        (source.data == NULL && source.len != 0U) ||
        source.len >= capacity ||
        (source.data != NULL && memchr(source.data, '\0', source.len) != NULL))
        return CIS_ERR_INTEGRITY;
    if (source.len > 0U) memcpy(destination, source.data, source.len);
    destination[source.len] = '\0';
    return CIS_OK;
}

/* 释放单条结果中的 metadata 动态缓冲区。 */
static void audit_query_item_clear(cis_audit_query_item_t *item)
{
    if (item == NULL) return;
    free(item->metadata_json);
    memset(item, 0, sizeof(*item));
}

/* 释放查询结果的全部自有内存；允许重复调用。 */
void cis_audit_query_result_destroy(cis_audit_query_result_t *result)
{
    size_t i;
    if (result == NULL) return;
    for (i = 0U; i < result->count; ++i)
        audit_query_item_clear(&result->items[i]);
    free(result->items);
    memset(result, 0, sizeof(*result));
}

/* 将一条审计 Repository 记录深拷贝到结果数组。 */
static cis_status_t audit_query_collect_event(
    uint64_t event_id, const cis_audit_event_t *event,
    void *user_data, cis_error_t *error)
{
    audit_query_collector_t *collector = (audit_query_collector_t *)user_data;
    cis_audit_query_item_t *item;
    cis_status_t status;
    if (collector == NULL || collector->result == NULL || event == NULL ||
        collector->result->count >= collector->capacity || event_id == 0U ||
        event->occurred_at_utc_ms < 0 ||
        event->actor_type < CIS_AUDIT_ACTOR_USER ||
        event->actor_type > CIS_AUDIT_ACTOR_INTERNAL_SERVICE ||
        event->result_code < CIS_AUDIT_RESULT_SUCCESS ||
        event->result_code > CIS_AUDIT_RESULT_DENIED) {
        audit_query_error(error, CIS_ERR_INTEGRITY,
                          "audit_query.invalid_repository_record");
        return CIS_ERR_INTEGRITY;
    }
    if ((uint64_t)event->occurred_at_utc_ms > (uint64_t)INT64_MAX ||
        (event->metadata_json.data == NULL && event->metadata_json.len != 0U)) {
        audit_query_error(error, CIS_ERR_INTEGRITY,
                          "audit_query.invalid_repository_record");
        return CIS_ERR_INTEGRITY;
    }
    item = &collector->result->items[collector->result->count];
    memset(item, 0, sizeof(*item));
    item->event_id = event_id;
    item->occurred_at_utc_ms = event->occurred_at_utc_ms;
    item->actor_type = event->actor_type;
    item->result_code = event->result_code;
    status = audit_query_copy_text(item->actor_id, sizeof(item->actor_id),
                                   event->actor_id);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->action_code, sizeof(item->action_code), event->action_code);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->object_type, sizeof(item->object_type), event->object_type);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->object_id, sizeof(item->object_id), event->object_id);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->source_address, sizeof(item->source_address), event->source_address);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->request_id, sizeof(item->request_id), event->request_id);
    if (status == CIS_OK) status = audit_query_copy_text(
        item->correlation_id, sizeof(item->correlation_id), event->correlation_id);
    if (status != CIS_OK) {
        audit_query_item_clear(item);
        audit_query_error(error, status, "audit_query.repository_text_invalid");
        return status;
    }
    if (event->metadata_json.data != NULL) {
        if (event->metadata_json.len > CIS_AUDIT_METADATA_MAX ||
            memchr(event->metadata_json.data, '\0', event->metadata_json.len) != NULL) {
            audit_query_item_clear(item);
            audit_query_error(error, CIS_ERR_INTEGRITY,
                              "audit_query.metadata_invalid");
            return CIS_ERR_INTEGRITY;
        }
        item->metadata_json = (char *)malloc(event->metadata_json.len + 1U);
        if (item->metadata_json == NULL) {
            audit_query_item_clear(item);
            audit_query_error(error, CIS_ERR_RESOURCE_EXHAUSTED,
                              "audit_query.result_allocation_failed");
            return CIS_ERR_RESOURCE_EXHAUSTED;
        }
        memcpy(item->metadata_json, event->metadata_json.data,
               event->metadata_json.len);
        item->metadata_json[event->metadata_json.len] = '\0';
        item->metadata_length = event->metadata_json.len;
    }
    collector->result->count++;
    return CIS_OK;
}

/* 统计查询筛选维度数量；只记录数量，不记录原始筛选值。 */
static unsigned int audit_query_filter_dimensions(
    const cis_audit_query_filter_t *filter)
{
    unsigned int count = 0U;
    if (filter->from_utc_ms != 0 || filter->to_utc_ms != 0) count++;
    if (filter->actor_type != 0 || filter->actor_id.data != NULL) count++;
    if (filter->action_code.data != NULL) count++;
    if (filter->object_type.data != NULL || filter->object_id.data != NULL) count++;
    if (filter->result_code != 0) count++;
    if (filter->before_utc_ms != 0) count++;
    return count;
}

/* 在调用方事务中追加审计查询访问事件，不提交事务。 */
static cis_status_t audit_query_append_access_event(
    cis_db_txn_t *txn, uint64_t principal_id, const char *action_code,
    cis_audit_result_t result_code, const cis_audit_query_context_t *context,
    cis_str_view_t metadata, cis_error_t *error)
{
    struct timespec now;
    char actor_id[32];
    cis_audit_event_t event;
    uint64_t event_id = 0U;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        audit_query_error(error, CIS_ERR_DEPENDENCY_UNAVAILABLE,
                          "audit_query.clock_unavailable");
        return CIS_ERR_DEPENDENCY_UNAVAILABLE;
    }
    (void)snprintf(actor_id, sizeof(actor_id), "%llu",
                   (unsigned long long)principal_id);
    memset(&event, 0, sizeof(event));
    event.occurred_at_utc_ms = (cis_timestamp_t)now.tv_sec * 1000 +
                               (cis_timestamp_t)(now.tv_nsec / 1000000L);
    event.actor_type = CIS_AUDIT_ACTOR_USER;
    event.actor_id = (cis_str_view_t){actor_id, strlen(actor_id)};
    event.action_code = (cis_str_view_t){action_code, strlen(action_code)};
    event.object_type = (cis_str_view_t){AUDIT_QUERY_RESOURCE,
                                         sizeof(AUDIT_QUERY_RESOURCE) - 1U};
    event.result_code = result_code;
    if (context != NULL) {
        event.source_address = context->source_address;
        event.request_id = context->request_id;
        event.correlation_id = context->correlation_id;
    }
    event.metadata_json = metadata;
    {
        cis_status_t status = cis_audit_append_event(txn, &event,
                                                      &event_id, error);
        memset(actor_id, 0, sizeof(actor_id));
        return status;
    }
}

/* 在独立写事务中追加审计查询成功事件。 */
static cis_status_t audit_query_append_success(
    cis_audit_query_service_t *service, uint64_t principal_id,
    const cis_audit_query_filter_t *filter,
    const cis_audit_query_context_t *context,
    const cis_audit_query_result_t *result, cis_error_t *error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_t *txn = NULL;
    char metadata[AUDIT_QUERY_METADATA_CAPACITY];
    cis_str_view_t metadata_view;
    cis_status_t status;
    int length;
    length = snprintf(metadata, sizeof(metadata),
        "{\"page_size\":%zu,\"returned\":%zu,\"has_more\":%s,\"filter_dimensions\":%u}",
        filter->page_size, result->count,
        result->has_more != 0U ? "true" : "false",
        audit_query_filter_dimensions(filter));
    if (length < 0 || (size_t)length >= sizeof(metadata)) {
        audit_query_error(error, CIS_ERR_INTEGRITY,
                          "audit_query.metadata_format_failed");
        return CIS_ERR_INTEGRITY;
    }
    metadata_view = (cis_str_view_t){metadata, (size_t)length};
    status = cis_db_txn_begin(service->db, &options, &txn, error);
    if (status == CIS_OK) status = audit_query_append_access_event(
        txn, principal_id, "audit.query", CIS_AUDIT_RESULT_SUCCESS,
        context, metadata_view, error);
    if (status == CIS_OK) status = cis_db_txn_commit(txn, error);
    else if (txn != NULL) (void)cis_db_txn_rollback(txn, NULL);
    if (txn != NULL) cis_db_txn_destroy(txn);
    memset(metadata, 0, sizeof(metadata));
    return status;
}

/* 创建审计查询应用服务。 */
cis_status_t cis_audit_query_service_create(
    cis_db_t *db, cis_audit_query_service_t **out_service,
    cis_error_t *out_error)
{
    cis_audit_query_service_t *service;
    if (out_service != NULL) *out_service = NULL;
    if (db == NULL || out_service == NULL) {
        audit_query_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "audit_query.invalid_service_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    service = (cis_audit_query_service_t *)calloc(1U, sizeof(*service));
    if (service == NULL) {
        audit_query_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                          "audit_query.service_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    service->db = db;
    *out_service = service;
    audit_query_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}

/* 销毁审计查询服务包装对象，不关闭数据库连接池。 */
void cis_audit_query_service_destroy(cis_audit_query_service_t *service)
{
    if (service == NULL) return;
    memset(service, 0, sizeof(*service));
    free(service);
}

/* 执行审计权限检查、分页读取和访问审计；失败时不返回部分数据。 */
cis_status_t cis_audit_query_execute(
    cis_audit_query_service_t *service,
    const cis_auth_principal_t *principal,
    const cis_audit_query_filter_t *filter,
    const cis_audit_query_context_t *context,
    cis_audit_query_result_t *out_result,
    cis_error_t *out_error)
{
    const cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    const cis_authz_scope_t global_scope = {
        CIS_AUTH_SCOPE_GLOBAL, {NULL, 0U}
    };
    static const cis_str_view_t permission = {
        AUDIT_QUERY_PERMISSION, sizeof(AUDIT_QUERY_PERMISSION) - 1U
    };
    static const cis_str_view_t resource = {
        AUDIT_QUERY_RESOURCE, sizeof(AUDIT_QUERY_RESOURCE) - 1U
    };
    cis_db_txn_t *txn = NULL;
    audit_query_collector_t collector;
    uint64_t principal_id = 0U, authz_version = 0U;
    uint8_t allowed = 0U;
    cis_status_t status;
    if (out_result != NULL) memset(out_result, 0, sizeof(*out_result));
    if (service == NULL || principal == NULL || filter == NULL ||
        out_result == NULL || !audit_query_valid_filter(filter) ||
        !audit_query_valid_context(context)) {
        audit_query_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                          "audit_query.invalid_query_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = cis_auth_principal_snapshot_internal(
        principal, &principal_id, &authz_version, out_error);
    if (status != CIS_OK) return status;
    (void)authz_version;
    out_result->items = (cis_audit_query_item_t *)calloc(
        filter->page_size, sizeof(*out_result->items));
    if (out_result->items == NULL) {
        audit_query_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                          "audit_query.result_allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    status = cis_db_txn_begin(service->db, &options, &txn, out_error);
    if (status != CIS_OK) goto failure;
    status = cis_authz_check(txn, principal, permission, resource,
                             &global_scope, &allowed, out_error);
    if (status != CIS_OK) goto rollback;
    if (allowed == 0U) {
        /* 权限拒绝事件尽力写入；即使写入失败也绝不返回审计数据。 */
        status = audit_query_append_access_event(
            txn, principal_id, "audit.query.denied", CIS_AUDIT_RESULT_DENIED,
            context, (cis_str_view_t){NULL, 0U}, out_error);
        if (status == CIS_OK) status = cis_db_txn_commit(txn, out_error);
        else (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
        txn = NULL;
        cis_audit_query_result_destroy(out_result);
        audit_query_error(out_error, CIS_ERR_PERMISSION_DENIED,
                          "audit_query.permission_denied");
        return CIS_ERR_PERMISSION_DENIED;
    }
    memset(&collector, 0, sizeof(collector));
    collector.result = out_result;
    collector.capacity = filter->page_size;
    status = cis_audit_query_page(txn, filter, audit_query_collect_event,
        &collector, &out_result->has_more, &out_result->next_utc_ms,
        &out_result->next_event_id, out_error);
    if (status != CIS_OK) goto rollback;
    status = cis_db_txn_commit(txn, out_error);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status != CIS_OK) goto failure;
    status = audit_query_append_success(service, principal_id, filter,
                                        context, out_result, out_error);
    if (status != CIS_OK) goto failure;
    audit_query_error(out_error, CIS_OK, "ok");
    return CIS_OK;

rollback:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
        txn = NULL;
    }
failure:
    if (txn != NULL) cis_db_txn_destroy(txn);
    cis_audit_query_result_destroy(out_result);
    return status;
}
