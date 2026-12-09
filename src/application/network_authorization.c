/*
 * 中文模块说明：本文件是网络授权管理用例层，事务边界在此统一控制。
 * 业务 Repository 和 AuditRepository 借用同一事务，避免业务成功但审计缺失。
 */

#define _POSIX_C_SOURCE 200809L

#include "certservers/application/network_authorization.h"
#include "certservers/modules/directory/ports/directory.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

/* 获取当前 UTC Unix 毫秒时间；系统时钟读取失败时返回内部错误。 */
static cis_status_t current_utc_ms(cis_timestamp_t *out_time,
                                   cis_error_t *error)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INTERNAL;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "application.clock_failed");
        }
        return CIS_ERR_INTERNAL;
    }
    *out_time = (cis_timestamp_t)now.tv_sec * 1000LL +
                (cis_timestamp_t)(now.tv_nsec / 1000000L);
    return CIS_OK;
}

/* 在调用方事务中追加成功事件；本函数不拥有也不提交事务。 */
static cis_status_t append_audit_event(
    cis_db_txn_t *txn, const cis_operation_context_t *context,
    const char *action, const char *object_type, const char *object_id,
    cis_error_t *error)
{
    cis_audit_event_t event;
    cis_timestamp_t now_ms;
    uint64_t audit_id = 0U;
    cis_status_t status = current_utc_ms(&now_ms, error);

    if (status != CIS_OK) return status;
    memset(&event, 0, sizeof(event));
    event.occurred_at_utc_ms = now_ms;
    event.actor_type = context->actor_type;
    event.actor_id = context->actor_id;
    event.action_code = (cis_str_view_t){action, strlen(action)};
    event.object_type = (cis_str_view_t){object_type, strlen(object_type)};
    event.object_id = (cis_str_view_t){object_id, strlen(object_id)};
    event.result_code = CIS_AUDIT_RESULT_SUCCESS;
    event.source_address = context->source_address;
    event.request_id = context->request_id;
    event.correlation_id = context->correlation_id;
    return cis_audit_append_event(txn, &event, &audit_id, error);
}

/* 将网络对象 ID 转成稳定文本后，委托通用审计追加函数写入事件。 */
static cis_status_t append_network_audit(
    cis_db_txn_t *txn, const cis_operation_context_t *context,
    const char *action, uint64_t object_id, cis_error_t *error)
{
    char object_text[32];
    int length = snprintf(object_text, sizeof(object_text), "%llu",
                          (unsigned long long)object_id);
    if (length <= 0 || (size_t)length >= sizeof(object_text)) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INTERNAL;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "application.object_id_format_failed");
        }
        return CIS_ERR_INTERNAL;
    }
    return append_audit_event(txn, context, action, "as_network",
                              object_text, error);
}

/* 统一结束用例事务；回滚无法确认时提升为 OUTCOME_UNKNOWN。 */
static cis_status_t finish_transaction(cis_db_txn_t *txn,
                                        cis_status_t operation_status,
                                        cis_error_t *error)
{
    cis_status_t status = operation_status;
    if (status == CIS_OK) {
        status = cis_db_txn_commit(txn, error);
    } else {
        cis_error_t original_error;
        cis_error_t rollback_error;
        cis_status_t rollback_status;
        if (error != NULL) original_error = *error;
        memset(&rollback_error, 0, sizeof(rollback_error));
        rollback_status = cis_db_txn_rollback(txn, &rollback_error);
        if (rollback_status == CIS_OK) {
            if (error != NULL) *error = original_error;
        } else {
            /* 回滚未获确认，不能把业务失败误报成已安全回滚。 */
            status = CIS_ERR_OUTCOME_UNKNOWN;
            if (error != NULL) {
                *error = rollback_error;
                error->code = CIS_ERR_OUTCOME_UNKNOWN;
                (void)snprintf(error->message_key, sizeof(error->message_key),
                               "%s", "application.rollback_outcome_unknown");
            }
        }
    }
    cis_db_txn_destroy(txn);
    return status;
}

/* 创建 AS 网络并记录成功审计；失败时清零输出 ID。 */
cis_status_t cis_network_service_create_as_network(
    cis_db_t *db, const cis_as_network_input_t *input,
    const cis_operation_context_t *context, uint64_t *out_network_id,
    cis_error_t *out_error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_status_t status;

    if (out_network_id != NULL) *out_network_id = 0U;
    if (db == NULL || input == NULL || context == NULL ||
        out_network_id == NULL) return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_txn_begin(db, &options, &txn, out_error);
    if (status != CIS_OK) return status;
    status = cis_network_authorization_create_as_network(
        txn, input, out_network_id, out_error);
    if (status == CIS_OK) {
        status = append_network_audit(txn, context,
            "network.as_network.create", *out_network_id, out_error);
    }
    status = finish_transaction(txn, status, out_error);
    if (status != CIS_OK) *out_network_id = 0U;
    return status;
}

/* 更新 AS 网络启停状态并记录审计，事务由本服务独占管理。 */
cis_status_t cis_network_service_set_as_network_enabled(
    cis_db_t *db, uint64_t network_id, uint8_t enabled,
    const cis_operation_context_t *context, cis_error_t *out_error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_status_t status;

    if (db == NULL || network_id == 0U || enabled > 1U || context == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_txn_begin(db, &options, &txn, out_error);
    if (status != CIS_OK) return status;
    status = cis_network_authorization_set_as_network_enabled(
        txn, network_id, enabled, out_error);
    if (status == CIS_OK) {
        status = append_network_audit(txn, context,
            enabled ? "network.as_network.enable" :
                      "network.as_network.disable",
            network_id, out_error);
    }
    return finish_transaction(txn, status, out_error);
}

/* 更新目录组网络授权并记录审计，事务由本服务独占管理。 */
cis_status_t cis_network_service_set_group_network(
    cis_db_t *db, uint64_t directory_group_id, uint64_t as_network_id,
    uint8_t enabled, const cis_operation_context_t *context,
    cis_error_t *out_error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    char object_text[48];
    int length;

    if (db == NULL || directory_group_id == 0U || as_network_id == 0U ||
        enabled > 1U || context == NULL) return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_txn_begin(db, &options, &txn, out_error);
    if (status != CIS_OK) return status;
    status = cis_network_authorization_set_group_network(
        txn, directory_group_id, as_network_id, enabled, out_error);
    if (status == CIS_OK) {
        length = snprintf(object_text, sizeof(object_text), "%llu:%llu",
            (unsigned long long)directory_group_id,
            (unsigned long long)as_network_id);
        if (length <= 0 || (size_t)length >= sizeof(object_text)) {
            status = CIS_ERR_INTERNAL;
            if (out_error != NULL) {
                memset(out_error, 0, sizeof(*out_error));
                out_error->code = status;
                (void)snprintf(out_error->message_key,
                    sizeof(out_error->message_key), "%s",
                    "application.authorization_id_format_failed");
            }
        } else {
            status = append_audit_event(txn, context,
                enabled ? "network.group_authorization.enable" :
                          "network.group_authorization.disable",
                "network_group_authorization", object_text, out_error);
        }
    }
    return finish_transaction(txn, status, out_error);
}

/*
 * 目录来源状态变化必须经过应用服务，避免目录启停绕过安全审计。
 * Repository 与审计事件借用同一事务；失败时整体回滚。
 */
cis_status_t cis_directory_service_set_source_enabled(
    cis_db_t *db, uint64_t source_id, uint8_t enabled,
    const cis_operation_context_t *context, cis_error_t *out_error)
{
    cis_db_txn_options_t options = {0U};
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    char object_text[32];
    int length;

    if (db == NULL || source_id == 0U || enabled > 1U || context == NULL)
        return CIS_ERR_INVALID_ARGUMENT;
    status = cis_db_txn_begin(db, &options, &txn, out_error);
    if (status != CIS_OK) return status;
    status = cis_directory_set_source_enabled(txn, source_id, enabled,
                                               out_error);
    if (status == CIS_OK) {
        length = snprintf(object_text, sizeof(object_text), "%llu",
                          (unsigned long long)source_id);
        if (length <= 0 || (size_t)length >= sizeof(object_text)) {
            status = CIS_ERR_INTERNAL;
            if (out_error != NULL) {
                memset(out_error, 0, sizeof(*out_error));
                out_error->code = status;
                (void)snprintf(out_error->message_key,
                    sizeof(out_error->message_key), "%s",
                    "application.directory_source_id_format_failed");
            }
        } else {
            status = append_audit_event(txn, context,
                enabled ? "directory.source.enable" :
                          "directory.source.disable",
                "directory_source", object_text, out_error);
        }
    }
    return finish_transaction(txn, status, out_error);
}
