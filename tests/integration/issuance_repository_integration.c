#define _POSIX_C_SOURCE 200809L
/* 中文集成测试：通过真实 MariaDB 验证签发配置版本持久化、发布和读取。 */
#include "certservers/modules/issuance/ports/issuer_repository.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
/* 将 NUL 结尾字符串转换为数据库接口使用的只读视图。 */
static cis_str_view_t view_of(const char *s)
{
    return (cis_str_view_t){s, strlen(s)};
}
/* 输出数据库集成测试失败位置和结构化错误键。 */
static int fail(const char *where, const cis_error_t *error)
{
    (void)fprintf(stderr, "%s: status=%d key=%s\n", where,
        error != NULL ? (int)error->code : -1,
        error != NULL ? error->message_key : "none");
    return 1;
}
/* 在 MariaDB 中创建、发布并重新读取签发配置版本。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    char profile_id[37], version_id[37], profile_name[64];
    cis_db_config_t config;
    cis_db_txn_options_t write_options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_options_t read_options = {1U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_issuer_profile_record_t profile;
    cis_issuer_profile_version_record_t version;
    cis_issuer_profile_version_record_buffer_t loaded;
    cis_error_t error = {0};
    cis_status_t status;
    int result = 1;
    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("MariaDB integration environment is incomplete\n", stderr);
        return 2;
    }
    (void)snprintf(profile_id, sizeof(profile_id),
        "00000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(version_id, sizeof(version_id),
        "10000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(profile_name, sizeof(profile_name), "issuance-integration-%ld",
                   (long)getpid());
    memset(&config, 0, sizeof(config));
    config.endpoint_type = CIS_DB_ENDPOINT_UNIX_SOCKET;
    config.endpoint = view_of(socket_path);
    config.database = view_of(database);
    config.username = view_of(username);
    config.password = view_of(password);
    config.pool_min = 1U;
    config.pool_max = 2U;
    config.connect_timeout_ms = 3000U;
    config.read_timeout_ms = 3000U;
    config.write_timeout_ms = 3000U;
    status = cis_db_open(&config, &db, &error);
    if (status != CIS_OK) return fail("db_open", &error);
    memset(&profile, 0, sizeof(profile));
    profile.issuer_profile_id = view_of(profile_id);
    profile.profile_name = view_of(profile_name);
    profile.lifecycle_state = view_of("ACTIVE");
    memset(&version, 0, sizeof(version));
    version.issuer_profile_version_id = view_of(version_id);
    version.issuer_profile_id = view_of(profile_id);
    version.version_no = 1U;
    version.lifecycle_state = view_of("DRAFT");
    version.signature_algorithm = view_of("SM2_WITH_SM3");
    version.default_validity_seconds = 86400U;
    version.max_validity_seconds = 31536000U;
    version.key_usage_mask = 1U;
    version.extended_key_usage_mask = 2U;
    version.serial_number_strategy = view_of("RANDOM_159");
    version.subject_policy_json = view_of("{}");
    version.san_policy_json = view_of("{}");
    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK)
        goto cleanup;
    status = cis_issuer_repository_insert_profile(txn, &profile, &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_insert_profile_version(txn, &version, &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_publish_profile_version(
            txn, version.issuer_profile_version_id, &error);
    if (status != CIS_OK) goto cleanup;
    status = cis_db_txn_commit(txn, &error);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status != CIS_OK) goto cleanup;
    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK)
        goto cleanup;
    status = cis_issuer_repository_find_profile_version(
        txn, version.issuer_profile_version_id, &loaded, &error);
    if (status != CIS_OK || loaded.record.lifecycle_state.data == NULL ||
        loaded.record.lifecycle_state.len != 9U ||
        memcmp(loaded.record.lifecycle_state.data, "PUBLISHED", 9U) != 0) {
        if (status == CIS_OK) {
            error.code = CIS_ERR_INTEGRITY;
            (void)snprintf(error.message_key, sizeof(error.message_key),
                           "%s", "issuance.integration.publish_state_mismatch");
        }
        goto cleanup;
    }
    if (cis_db_txn_commit(txn, &error) != CIS_OK) goto cleanup;
    cis_db_txn_destroy(txn);
    txn = NULL;
    result = 0;
cleanup:
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, NULL);
        cis_db_txn_destroy(txn);
    }
    if (db != NULL) {
        (void)cis_db_close(db, 3000U, NULL);
        cis_db_destroy(db);
    }
    if (result != 0) (void)fail("issuance_repository", &error);
    return result;
}
