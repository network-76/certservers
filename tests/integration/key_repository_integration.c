/* 中文集成测试：验证密钥元数据写入、摘要详情查询和非敏感分页列表。 */
#define _POSIX_C_SOURCE 200809L
#include "certservers/platform/database/db.h"
#include "certservers/modules/key/ports/key_repository.h"
#include "certservers/modules/key/ports/key_backup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 验证数据库环境变量完整。 */
static int key_test_environment(const char **socket_path, const char **database,
                                const char **username, const char **password)
{
    *socket_path = getenv("CIS_TEST_DB_SOCKET");
    *database = getenv("CIS_TEST_DB_NAME");
    *username = getenv("CIS_TEST_DB_USER");
    *password = getenv("CIS_TEST_DB_PASSWORD");
    return *socket_path != NULL && *database != NULL &&
           *username != NULL && *password != NULL;
}

/* 验证摘要记录的标识、用途、保护方式和生命周期字段。 */
static int key_test_summary_valid(const cis_key_list_record_t *record,
                                  cis_str_view_t expected_id)
{
    return record != NULL && record->key_id.data != NULL &&
        record->key_id.len == expected_id.len &&
        memcmp(record->key_id.data, expected_id.data, expected_id.len) == 0 &&
        record->algorithm.len == 3U &&
        memcmp(record->algorithm.data, "SM2", 3U) == 0 &&
        record->key_usage.len == 4U &&
        memcmp(record->key_usage.data, "SIGN", 4U) == 0 &&
        record->protection_mode.len == 8U &&
        memcmp(record->protection_mode.data, "SOFTWARE", 8U) == 0 &&
        record->storage_kind.len == 8U &&
        memcmp(record->storage_kind.data, "SOFTWARE", 8U) == 0 &&
        record->lifecycle_state.len == 6U &&
        memcmp(record->lifecycle_state.data, "ACTIVE", 6U) == 0;
}

/* 执行数据库 Repository 集成测试；所有测试记录最终通过事务回滚清理。 */
int main(void)
{
    const char *socket_path, *database, *username, *password;
    static const char key_id[] = "00000000-0000-4000-8000-000000000101";
    static const char protection_id[] = "00000000-0000-4000-8000-000000000102";
    static const char backup_id[] = "00000000-0000-4000-8000-000000000103";
    static const uint8_t public_material[] = {0x30U, 0x01U, 0x00U};
    static const uint8_t encrypted_material[] = {0x81U, 0x82U, 0x83U};
    static const uint8_t nonce[12] = {1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U};
    static const uint8_t tag[16] = {1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U};
    static const uint8_t wrapped_dek[16] = {0x31U};
    static const uint8_t digest[32] = {0x41U};
    cis_db_config_t config;
    cis_db_txn_options_t options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_key_record_t input;
    cis_key_list_record_t detail;
    cis_key_list_record_t rows[8];
    cis_key_backup_record_t backup_input;
    cis_key_backup_list_record_t backup_rows[8];
    cis_key_backup_record_buffer_t full_backup_rows[8];
    cis_error_t error = {0};
    size_t count = 0U, backup_count = 0U, full_backup_count = 0U, i;
    int found = 0, backup_found = 0, result = 1;
    cis_status_t status;

    if (!key_test_environment(&socket_path, &database, &username, &password)) {
        fputs("key repository integration environment incomplete\n", stderr);
        return 2;
    }
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = (cis_str_view_t){socket_path, strlen(socket_path)};
    config.database = (cis_str_view_t){database, strlen(database)};
    config.username = (cis_str_view_t){username, strlen(username)};
    config.password = (cis_str_view_t){password, strlen(password)};
    config.pool_min = 1U; config.pool_max = 1U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    if (cis_db_open(&config, &db, &error) != CIS_OK) {
        fprintf(stderr, "database open failed: %s\n", error.message_key);
        return 1;
    }
    if (cis_db_txn_begin(db, &options, &txn, &error) != CIS_OK) {
        fprintf(stderr, "transaction begin failed: %s\n", error.message_key);
        goto cleanup;
    }
    memset(&input, 0, sizeof(input));
    input.key_id = (cis_str_view_t){key_id, 36U};
    input.algorithm = (cis_str_view_t){"SM2", 3U};
    input.key_usage = (cis_str_view_t){"SIGN", 4U};
    input.protection_mode = (cis_str_view_t){"SOFTWARE", 8U};
    input.storage_kind = (cis_str_view_t){"SOFTWARE", 8U};
    input.lifecycle_state = (cis_str_view_t){"ACTIVE", 6U};
    input.owner_object_type = (cis_str_view_t){"TEST", 4U};
    input.owner_object_id = (cis_str_view_t){"key-repository-integration", 26U};
    input.public_material = (cis_str_view_t){(const char *)public_material, sizeof(public_material)};
    input.encrypted_private_material = (cis_str_view_t){
        (const char *)encrypted_material, sizeof(encrypted_material)};
    input.private_material_nonce = (cis_str_view_t){(const char *)nonce, sizeof(nonce)};
    input.private_material_tag = (cis_str_view_t){(const char *)tag, sizeof(tag)};
    input.protection_key_id = (cis_str_view_t){protection_id, 36U};
    status = cis_key_repository_insert(txn, &input, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "key insert failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(&detail, 0, sizeof(detail));
    status = cis_key_repository_find_summary(
        txn, (cis_str_view_t){key_id, 36U}, &detail, &error);
    if (status != CIS_OK || !key_test_summary_valid(&detail,
            (cis_str_view_t){key_id, 36U})) {
        fprintf(stderr, "summary detail query failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(&detail, 0, sizeof(detail));
    status = cis_key_repository_find_summary_for_update(
        txn, (cis_str_view_t){key_id, 36U}, &detail, &error);
    if (status != CIS_OK || !key_test_summary_valid(&detail,
            (cis_str_view_t){key_id, 36U})) {
        fprintf(stderr, "row-locked summary query failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(&backup_input, 0, sizeof(backup_input));
    backup_input.backup_id = (cis_str_view_t){backup_id, 36U};
    backup_input.key_id = (cis_str_view_t){key_id, 36U};
    backup_input.storage_locator = (cis_str_view_t){backup_id, 36U};
    backup_input.wrapped_data_key = (cis_str_view_t){(const char *)wrapped_dek, sizeof(wrapped_dek)};
    backup_input.content_nonce = (cis_str_view_t){(const char *)nonce, sizeof(nonce)};
    backup_input.content_tag = (cis_str_view_t){(const char *)tag, sizeof(tag)};
    backup_input.integrity_digest = (cis_str_view_t){(const char *)digest, sizeof(digest)};
    backup_input.lifecycle_state = (cis_str_view_t){"CREATING", 8U};
    status = cis_key_backup_repository_insert(txn, &backup_input, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "backup insert failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(backup_rows, 0, sizeof(backup_rows));
    status = cis_key_backup_repository_list_summary_by_key(
        txn, (cis_str_view_t){key_id, 36U}, 0U, backup_rows, 8U,
        &backup_count, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "backup summary query failed: status=%d key=%s\\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    for (i = 0U; i < backup_count; ++i) {
        if (backup_rows[i].backup_id.len == 36U &&
            memcmp(backup_rows[i].backup_id.data, backup_id, 36U) == 0 &&
            backup_rows[i].key_id.len == 36U &&
            memcmp(backup_rows[i].key_id.data, key_id, 36U) == 0 &&
            backup_rows[i].lifecycle_state.len == 8U &&
            memcmp(backup_rows[i].lifecycle_state.data, "CREATING", 8U) == 0)
            backup_found = 1;
    }
    if (!backup_found) {
        fputs("backup summary projection did not return inserted copy\n", stderr);
        goto cleanup;
    }
    memset(full_backup_rows, 0, sizeof(full_backup_rows));
    status = cis_key_backup_repository_list_by_key(
        txn, (cis_str_view_t){key_id, 36U}, 0U, full_backup_rows, 8U,
        &full_backup_count, &error);
    if (status != CIS_OK || full_backup_count != 1U ||
        full_backup_rows[0].record.storage_locator.len != 36U ||
        full_backup_rows[0].record.wrapped_data_key.len != sizeof(wrapped_dek)) {
        fprintf(stderr, "internal backup metadata query failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    memset(rows, 0, sizeof(rows));
    status = cis_key_repository_list(txn, (cis_str_view_t){NULL, 0U},
        (cis_str_view_t){"ACTIVE", 6U}, 0U, rows, 8U, &count, &error);
    if (status != CIS_OK) {
        fprintf(stderr, "summary list query failed: status=%d key=%s\n",
                (int)status, error.message_key);
        goto cleanup;
    }
    for (i = 0U; i < count; ++i) {
        if (rows[i].key_id.len == 36U &&
            memcmp(rows[i].key_id.data, key_id, 36U) == 0) {
            if (!key_test_summary_valid(&rows[i], (cis_str_view_t){key_id, 36U})) {
                fputs("summary list returned invalid metadata\n", stderr);
                goto cleanup;
            }
            found = 1;
        }
    }
    if (!found) {
        fputs("inserted key missing from summary list\n", stderr);
        goto cleanup;
    }
    status = cis_key_repository_find_summary(txn,
        (cis_str_view_t){"00000000-0000-4000-8000-000000000199", 36U},
        &detail, &error);
    if (status != CIS_ERR_NOT_FOUND) {
        fprintf(stderr, "missing key expected NOT_FOUND, got %d\n", (int)status);
        goto cleanup;
    }
    result = 0;
cleanup:
    if (txn != NULL) {
        if (cis_db_txn_rollback(txn, &error) != CIS_OK) result = 1;
        cis_db_txn_destroy(txn);
    }
    if (cis_db_close(db, 3000U, &error) != CIS_OK) result = 1;
    cis_db_destroy(db);
    if (result == 0) puts("Key repository integration: OK");
    return result;
}
