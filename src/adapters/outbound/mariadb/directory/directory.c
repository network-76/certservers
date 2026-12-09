/*
 * 中文模块说明：本文件负责目录来源状态和目录组完整快照的数据库持久化。
 * 目录访问必须在数据库事务外完成，快照替换必须在单个事务内原子提交。
 */

#include "certservers/modules/directory/ports/directory.h"

#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

/* 统一填充稳定错误键，避免把 SQL 或目录数据写入错误消息。 */
static void directory_error(cis_error_t *error, cis_status_t status,
                            const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

static cis_status_t prepare(cis_db_txn_t *txn, const char *sql,
                            cis_db_stmt_t **out_stmt, cis_error_t *error)
{
    cis_str_view_t view = {sql, strlen(sql)};
    return cis_db_stmt_prepare(txn, view, out_stmt, error);
}

static cis_status_t bind_u64(cis_db_stmt_t *stmt, size_t index,
                             uint64_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_U64;
    parameter.as.u64 = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

static cis_status_t bind_bool(cis_db_stmt_t *stmt, size_t index,
                              uint8_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_BOOL;
    parameter.as.boolean = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

static cis_status_t bind_text(cis_db_stmt_t *stmt, size_t index,
                              cis_str_view_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_TEXT;
    parameter.as.text = value;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

static cis_status_t bind_null(cis_db_stmt_t *stmt, size_t index,
                              cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_NULL;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

/* 不依赖 UPDATE 的 affected_rows，避免“状态未变化”被误判为对象不存在。 */
static cis_status_t require_source(cis_db_txn_t *txn, uint64_t source_id,
                                   cis_error_t *error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_db_fetch_result_t fetched = CIS_DB_FETCH_DONE;
    cis_status_t status = prepare(txn,
        "SELECT id FROM cis_directory_source WHERE id=? FOR UPDATE",
        &stmt, error);
    if (status == CIS_OK) status = bind_u64(stmt, 0U, source_id, error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status == CIS_OK && fetched != CIS_DB_FETCH_ROW) {
        directory_error(error, CIS_ERR_NOT_FOUND, "directory.source_not_found");
        return CIS_ERR_NOT_FOUND;
    }
    return status;
}

cis_status_t cis_directory_set_source_enabled(
    cis_db_txn_t *txn, uint64_t source_id, uint8_t enabled,
    cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || source_id == 0U || enabled > 1U) {
        directory_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "directory.invalid_source_state");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = require_source(txn, source_id, out_error);
    if (status == CIS_OK) {
        status = prepare(txn,
            "UPDATE cis_directory_source SET enabled=?, updated_at=UTC_TIMESTAMP(6) WHERE id=?",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_bool(stmt, 0U, enabled, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 1U, source_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_directory_sync_begin(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || source_id == 0U) {
        directory_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "directory.invalid_sync_source");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = require_source(txn, source_id, out_error);
    if (status == CIS_OK) {
        status = prepare(txn,
            "UPDATE cis_directory_group_ref "
            "SET is_active=0, sync_state=2, updated_at=UTC_TIMESTAMP(6) "
            "WHERE source_id=?",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_u64(stmt, 0U, source_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_directory_sync_upsert_group(
    cis_db_txn_t *txn, uint64_t source_id,
    const cis_directory_group_snapshot_t *group,
    cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || source_id == 0U || group == NULL ||
        group->external_object_id.data == NULL ||
        group->external_object_id.len == 0U ||
        group->external_object_id.len > 255U ||
        (group->group_kind != 1U && group->group_kind != 2U) ||
        group->display_name.data == NULL || group->display_name.len == 0U ||
        group->display_name.len > 255U ||
        (group->distinguished_name.data == NULL &&
         group->distinguished_name.len != 0U) ||
        group->distinguished_name.len > 1024U ||
        memchr(group->external_object_id.data, '\0',
               group->external_object_id.len) != NULL ||
        memchr(group->display_name.data, '\0', group->display_name.len) != NULL ||
        (group->distinguished_name.data != NULL &&
         memchr(group->distinguished_name.data, '\0',
                group->distinguished_name.len) != NULL)) {
        directory_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "directory.invalid_group_snapshot");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    status = require_source(txn, source_id, out_error);
    if (status == CIS_OK) {
        status = prepare(txn,
            "INSERT INTO cis_directory_group_ref "
            "(source_id,external_object_id,group_kind,display_name,"
            "distinguished_name,sync_state,is_active,last_synced_at) "
            "VALUES (?,?,?,?,?,2,1,UTC_TIMESTAMP(6)) "
            "ON DUPLICATE KEY UPDATE display_name=VALUES(display_name), "
            "distinguished_name=VALUES(distinguished_name), "
            "sync_state=2, is_active=1, last_synced_at=UTC_TIMESTAMP(6), "
            "updated_at=UTC_TIMESTAMP(6)",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_u64(stmt, 0U, source_id, out_error);
    if (status == CIS_OK) status = bind_text(stmt, 1U, group->external_object_id, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 2U, group->group_kind, out_error);
    if (status == CIS_OK) status = bind_text(stmt, 3U, group->display_name, out_error);
    if (status == CIS_OK) {
        status = group->distinguished_name.data == NULL
            ? bind_null(stmt, 4U, out_error)
            : bind_text(stmt, 4U, group->distinguished_name, out_error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_directory_sync_complete(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || source_id == 0U) {
        directory_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "directory.invalid_sync_source");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = require_source(txn, source_id, out_error);
    if (status == CIS_OK) {
        status = prepare(txn,
            "UPDATE cis_directory_group_ref "
            "SET sync_state=1, updated_at=UTC_TIMESTAMP(6) "
            "WHERE source_id=?",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_u64(stmt, 0U, source_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_directory_sync_mark_failed(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    if (txn == NULL || source_id == 0U) {
        directory_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "directory.invalid_sync_source");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = require_source(txn, source_id, out_error);
    if (status == CIS_OK) {
        status = prepare(txn,
            "UPDATE cis_directory_group_ref "
            "SET sync_state=3, is_active=0, updated_at=UTC_TIMESTAMP(6) "
            "WHERE source_id=?",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_u64(stmt, 0U, source_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}
