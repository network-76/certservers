/*
 * 中文模块说明：本文件实现 AS 网络及目录组网络授权的数据访问。
 * 授权判定必须同时检查来源、目录组同步状态、授权关系和网络启用状态。
 */

#include "certservers/modules/network/ports/network_authorization.h"

#include "certservers/platform/database/statement.h"

#include <stdio.h>
#include <string.h>

static void repo_error(cis_error_t *error, cis_status_t status,
                       const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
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

static cis_status_t bind_text(cis_db_stmt_t *stmt, size_t index,
                              cis_str_view_t value, cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_TEXT;
    parameter.as.text = value;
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

static cis_status_t bind_null(cis_db_stmt_t *stmt, size_t index,
                              cis_error_t *error)
{
    cis_db_value_t parameter;
    memset(&parameter, 0, sizeof(parameter));
    parameter.type = CIS_DB_VALUE_NULL;
    return cis_db_stmt_bind(stmt, index, &parameter, error);
}

static int value_as_u64(const cis_db_value_t *value, uint64_t *out)
{
    if (value->type == CIS_DB_VALUE_U64) {
        *out = value->as.u64;
        return 1;
    }
    if (value->type == CIS_DB_VALUE_I64 && value->as.i64 >= 0) {
        *out = (uint64_t)value->as.i64;
        return 1;
    }
    return 0;
}

static int copy_text_column(const cis_db_value_t *value,
                            char *destination, size_t capacity)
{
    if (value->type == CIS_DB_VALUE_NULL) {
        if (capacity == 0U) return 0;
        destination[0] = '\0';
        return 1;
    }
    if (value->type != CIS_DB_VALUE_TEXT || value->as.text.len >= capacity) {
        return 0;
    }
    if (value->as.text.len != 0U) {
        memcpy(destination, value->as.text.data, value->as.text.len);
    }
    destination[value->as.text.len] = '\0';
    return 1;
}

static cis_status_t prepare(cis_db_txn_t *txn, const char *sql,
                            cis_db_stmt_t **out_stmt, cis_error_t *error)
{
    cis_str_view_t view;
    view.data = sql;
    view.len = strlen(sql);
    return cis_db_stmt_prepare(txn, view, out_stmt, error);
}

cis_status_t cis_network_authorization_create_as_network(
    cis_db_txn_t *txn, const cis_as_network_input_t *input,
    uint64_t *out_network_id, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;

    if (out_network_id != NULL) *out_network_id = 0U;
    if (txn == NULL || input == NULL || out_network_id == NULL ||
        input->network_code.data == NULL || input->network_code.len == 0U ||
        input->network_code.len > 64U || input->network_name.data == NULL ||
        input->network_name.len == 0U || input->network_name.len > 128U ||
        (input->description.data == NULL && input->description.len != 0U) ||
        (input->description.data != NULL && input->description.len > 512U) ||
        memchr(input->network_code.data, '\0', input->network_code.len) != NULL ||
        memchr(input->network_name.data, '\0', input->network_name.len) != NULL ||
        (input->description.data != NULL &&
         memchr(input->description.data, '\0', input->description.len) != NULL)) {
        repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                   "network_authorization.invalid_network");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    status = prepare(txn,
        "INSERT INTO cis_as_network "
        "(network_code, network_name, description, enabled) VALUES (?, ?, ?, 1)",
        &stmt, out_error);
    if (status != CIS_OK) return status;

    status = bind_text(stmt, 0U, input->network_code, out_error);
    if (status == CIS_OK) status = bind_text(stmt, 1U, input->network_name, out_error);
    if (status == CIS_OK) {
        status = input->description.data == NULL
            ? bind_null(stmt, 2U, out_error)
            : bind_text(stmt, 2U, input->description, out_error);
    }
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) {
        status = cis_db_stmt_last_insert_id(stmt, out_network_id, out_error);
        if (status == CIS_OK && *out_network_id == 0U) {
            status = CIS_ERR_INTEGRITY;
            repo_error(out_error, status, "network_authorization.insert_id_missing");
        }
    }
    cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_network_authorization_set_as_network_enabled(
    cis_db_txn_t *txn, uint64_t network_id, uint8_t enabled,
    cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;

    if (txn == NULL || network_id == 0U || enabled > 1U) {
        repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                   "network_authorization.invalid_network_state");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    status = prepare(txn,
        "UPDATE cis_as_network SET enabled=?, updated_at=UTC_TIMESTAMP(6) WHERE id=?",
        &stmt, out_error);
    if (status == CIS_OK) status = bind_bool(stmt, 0U, enabled, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 1U, network_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    if (status != CIS_OK) return status;

    {
        uint64_t affected = 0U;
        stmt = NULL;
        status = prepare(txn, "SELECT id FROM cis_as_network WHERE id=?",
                         &stmt, out_error);
        if (status == CIS_OK) status = bind_u64(stmt, 0U, network_id, out_error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
        if (status == CIS_OK) {
            cis_db_fetch_result_t fetched;
            status = cis_db_stmt_fetch(stmt, &fetched, out_error);
            if (status == CIS_OK && fetched == CIS_DB_FETCH_ROW) {
                cis_db_value_t value;
                status = cis_db_stmt_column(stmt, 0U, &value, out_error);
                if (status == CIS_OK && !value_as_u64(&value, &affected)) {
                    status = CIS_ERR_INTEGRITY;
                    repo_error(out_error, status, "network_authorization.invalid_id_result");
                }
            } else if (status == CIS_OK) {
                status = CIS_ERR_NOT_FOUND;
                repo_error(out_error, status, "network_authorization.network_not_found");
            }
        }
        if (stmt != NULL) cis_db_stmt_destroy(stmt);
    }
    return status;
}

cis_status_t cis_network_authorization_list_as_networks(
    cis_db_txn_t *txn, uint64_t offset, uint64_t limit,
    cis_as_network_record_t *records, size_t record_capacity,
    size_t *out_count, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    size_t count = 0U;

    if (out_count != NULL) *out_count = 0U;
    if (txn == NULL || out_count == NULL || records == NULL ||
        limit == 0U || limit > 500U || limit > (uint64_t)record_capacity) {
        repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                   "network_authorization.invalid_list_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    status = prepare(txn,
        "SELECT id, network_code, network_name, description, enabled "
        "FROM cis_as_network ORDER BY network_code, id LIMIT ? OFFSET ?",
        &stmt, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 0U, limit, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 1U, offset, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);

    while (status == CIS_OK) {
        cis_db_fetch_result_t fetched;
        status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (status != CIS_OK || fetched == CIS_DB_FETCH_DONE) break;
        if (count >= record_capacity) {
            status = CIS_ERR_BUFFER_TOO_SMALL;
            repo_error(out_error, status, "network_authorization.list_buffer_too_small");
            break;
        }
        {
            cis_db_value_t value;
            cis_as_network_record_t *record = &records[count];
            memset(record, 0, sizeof(*record));
            status = cis_db_stmt_column(stmt, 0U, &value, out_error);
            if (status == CIS_OK && !value_as_u64(&value, &record->id)) status = CIS_ERR_INTEGRITY;
            if (status == CIS_OK) status = cis_db_stmt_column(stmt, 1U, &value, out_error);
            if (status == CIS_OK && !copy_text_column(&value, record->network_code,
                                                       sizeof(record->network_code))) status = CIS_ERR_BUFFER_TOO_SMALL;
            if (status == CIS_OK) status = cis_db_stmt_column(stmt, 2U, &value, out_error);
            if (status == CIS_OK && !copy_text_column(&value, record->network_name,
                                                       sizeof(record->network_name))) status = CIS_ERR_BUFFER_TOO_SMALL;
            if (status == CIS_OK) status = cis_db_stmt_column(stmt, 3U, &value, out_error);
            if (status == CIS_OK && !copy_text_column(&value, record->description,
                                                       sizeof(record->description))) status = CIS_ERR_BUFFER_TOO_SMALL;
            if (status == CIS_OK) status = cis_db_stmt_column(stmt, 4U, &value, out_error);
            if (status == CIS_OK) {
                uint64_t enabled = 0U;
                if (!value_as_u64(&value, &enabled) || enabled > 1U) {
                    status = CIS_ERR_INTEGRITY;
                } else {
                    record->enabled = (uint8_t)enabled;
                }
            }
            if (status != CIS_OK) {
                if (status == CIS_ERR_INTEGRITY) {
                    repo_error(out_error, status, "network_authorization.invalid_network_row");
                } else if (status == CIS_ERR_BUFFER_TOO_SMALL) {
                    repo_error(out_error, status, "network_authorization.network_field_too_large");
                }
                break;
            }
        }
        count++;
    }

    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    *out_count = count;
    return status;
}

cis_status_t cis_network_authorization_set_group_network(
    cis_db_txn_t *txn, uint64_t directory_group_id, uint64_t as_network_id,
    uint8_t enabled, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;

    if (txn == NULL || directory_group_id == 0U || as_network_id == 0U ||
        enabled > 1U) {
        repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                   "network_authorization.invalid_group_network");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    if (enabled != 0U) {
        cis_db_fetch_result_t fetched;
        status = prepare(txn,
            "SELECT g.id FROM cis_directory_group_ref g "
            "JOIN cis_directory_source s ON s.id=g.source_id "
            "JOIN cis_as_network n ON n.id=? "
            "WHERE g.id=? AND g.is_active=1 AND g.sync_state=1 "
            "AND s.enabled=1 AND n.enabled=1",
            &stmt, out_error);
        if (status == CIS_OK) status = bind_u64(stmt, 0U, as_network_id, out_error);
        if (status == CIS_OK) status = bind_u64(stmt, 1U, directory_group_id, out_error);
        if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
        if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
        if (stmt != NULL) cis_db_stmt_destroy(stmt);
        stmt = NULL;
        if (status != CIS_OK) return status;
        if (fetched != CIS_DB_FETCH_ROW) {
            repo_error(out_error, CIS_ERR_INVALID_STATE,
                       "network_authorization.group_or_network_inactive");
            return CIS_ERR_INVALID_STATE;
        }

        status = prepare(txn,
            "INSERT INTO cis_network_group_authorization "
            "(directory_group_id, as_network_id, enabled) VALUES (?, ?, 1) "
            "ON DUPLICATE KEY UPDATE enabled=1, updated_at=UTC_TIMESTAMP(6)",
            &stmt, out_error);
    } else {
        status = prepare(txn,
            "UPDATE cis_network_group_authorization "
            "SET enabled=0, updated_at=UTC_TIMESTAMP(6) "
            "WHERE directory_group_id=? AND as_network_id=?",
            &stmt, out_error);
    }
    if (status == CIS_OK) status = bind_u64(stmt, 0U, directory_group_id, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 1U, as_network_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}

cis_status_t cis_network_authorization_is_group_allowed(
    cis_db_txn_t *txn, uint64_t directory_group_id, uint64_t as_network_id,
    uint8_t *out_allowed, cis_error_t *out_error)
{
    cis_db_stmt_t *stmt = NULL;
    cis_status_t status;
    cis_db_fetch_result_t fetched;

    if (out_allowed != NULL) *out_allowed = 0U;
    if (txn == NULL || directory_group_id == 0U || as_network_id == 0U ||
        out_allowed == NULL) {
        repo_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                   "network_authorization.invalid_authorization_query");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    status = prepare(txn,
        "SELECT 1 FROM cis_network_group_authorization a "
        "JOIN cis_directory_group_ref g ON g.id=a.directory_group_id "
        "JOIN cis_directory_source s ON s.id=g.source_id "
        "JOIN cis_as_network n ON n.id=a.as_network_id "
        "WHERE a.directory_group_id=? AND a.as_network_id=? "
        "AND a.enabled=1 AND g.is_active=1 AND g.sync_state=1 "
        "AND s.enabled=1 AND n.enabled=1 LIMIT 1",
        &stmt, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 0U, directory_group_id, out_error);
    if (status == CIS_OK) status = bind_u64(stmt, 1U, as_network_id, out_error);
    if (status == CIS_OK) status = cis_db_stmt_execute(stmt, out_error);
    if (status == CIS_OK) status = cis_db_stmt_fetch(stmt, &fetched, out_error);
    if (status == CIS_OK) *out_allowed = fetched == CIS_DB_FETCH_ROW ? 1U : 0U;
    if (stmt != NULL) cis_db_stmt_destroy(stmt);
    return status;
}
