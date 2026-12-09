#define _POSIX_C_SOURCE 200809L
/* 中文集成测试：通过真实 MariaDB 验证签发实例、配置版本和证书 Repository。 */
#include "certservers/modules/certificate/ports/certificate_repository.h"
#include "certservers/modules/issuance/ports/issuer_repository.h"
#include "certservers/modules/key/ports/key_repository.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 将 NUL 结尾字符串转换为数据库接口使用的只读视图。 */
static cis_str_view_t view_of(const char *value)
{
    return (cis_str_view_t){value, strlen(value)};
}

/* 输出数据库集成测试失败位置和结构化错误键。 */
static int fail(const char *where, const cis_error_t *error)
{
    (void)fprintf(stderr, "%s: status=%d key=%s\n", where,
        error != NULL ? (int)error->code : -1,
        error != NULL ? error->message_key : "none");
    return 1;
}

/* 检查查询返回的签发实例及证书引用与写入值一致。 */
static int issuer_record_matches(
    const cis_issuer_instance_record_buffer_t *record,
    const char *issuer_id, const char *key_id, const char *certificate_id)
{
    return record->record.issuer_instance_id.len == 36U &&
        memcmp(record->record.issuer_instance_id.data, issuer_id, 36U) == 0 &&
        record->record.signing_key_id.len == 36U &&
        memcmp(record->record.signing_key_id.data, key_id, 36U) == 0 &&
        record->record.issuer_certificate_id.len == 36U &&
        memcmp(record->record.issuer_certificate_id.data, certificate_id, 36U) == 0 &&
        record->record.lifecycle_state.len == 6U &&
        memcmp(record->record.lifecycle_state.data, "ACTIVE", 6U) == 0;
}

/* 在真实 MariaDB 中验证签发实例状态 CAS、配置发布/绑定和证书读写。 */
int main(void)
{
    const char *socket_path = getenv("CIS_TEST_DB_SOCKET");
    const char *database = getenv("CIS_TEST_DB_NAME");
    const char *username = getenv("CIS_TEST_DB_USER");
    const char *password = getenv("CIS_TEST_DB_PASSWORD");
    char key_id[37], protection_id[37], issuer_id[37];
    char profile_id[37], version_id[37], certificate_id[37], profile_name[64];
    static const uint8_t public_material[] = {0x30U, 0x01U, 0x00U};
    static const uint8_t encrypted_material[] = {0x81U, 0x82U, 0x83U};
    static const uint8_t nonce[12] = {1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U};
    static const uint8_t tag[16] = {1U,2U,3U,4U,5U,6U,7U,8U,9U,10U,11U,12U,13U,14U,15U,16U};
    static const uint8_t serial[] = {0x01U, 0x23U, 0x45U};
    static const uint8_t subject_dn[] = {0x30U, 0x00U};
    static const uint8_t certificate_der[] = {0x30U, 0x03U, 0x02U, 0x01U, 0x01U};
    static const uint8_t public_fingerprint[32] = {0x11U};
    static const uint8_t certificate_fingerprint[32] = {0x22U};
    cis_db_config_t config;
    cis_db_txn_options_t write_options = {0U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_txn_options_t read_options = {1U, CIS_DB_ISOLATION_READ_COMMITTED};
    cis_db_t *db = NULL;
    cis_db_txn_t *txn = NULL;
    cis_key_record_t key_record;
    cis_issuer_instance_record_t issuer;
    cis_issuer_instance_record_buffer_t loaded_issuer;
    cis_issuer_profile_record_t profile;
    cis_issuer_profile_version_record_t version;
    cis_issuer_profile_version_record_buffer_t loaded_version;
    cis_certificate_record_t certificate;
    cis_certificate_record_buffer_t loaded_certificate;
    cis_certificate_record_buffer_t loaded_by_serial;
    cis_error_t error = {0};
    cis_status_t status;
    int result = 1;

    if (socket_path == NULL || database == NULL || username == NULL || password == NULL) {
        fputs("MariaDB integration environment is incomplete\n", stderr);
        return 2;
    }
    (void)snprintf(key_id, sizeof(key_id), "00000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(protection_id, sizeof(protection_id), "10000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(issuer_id, sizeof(issuer_id), "20000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(profile_id, sizeof(profile_id), "30000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(version_id, sizeof(version_id), "40000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(certificate_id, sizeof(certificate_id), "50000000-0000-4000-8000-%012x", (unsigned)getpid());
    (void)snprintf(profile_name, sizeof(profile_name), "issuance-integration-%ld", (long)getpid());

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
    if (cis_db_txn_begin(db, &write_options, &txn, &error) != CIS_OK)
        goto cleanup;

    /* 为签发实例建立真实密钥元数据行，私钥材料仅为测试占位密文。 */
    memset(&key_record, 0, sizeof(key_record));
    key_record.key_id = view_of(key_id);
    key_record.algorithm = view_of("SM2");
    key_record.key_usage = view_of("SIGN");
    key_record.protection_mode = view_of("SOFTWARE");
    key_record.storage_kind = view_of("SOFTWARE");
    key_record.lifecycle_state = view_of("ACTIVE");
    key_record.owner_object_type = view_of("TEST");
    key_record.owner_object_id = view_of("issuance-repository-integration");
    key_record.public_material = (cis_str_view_t){(const char *)public_material, sizeof(public_material)};
    key_record.encrypted_private_material = (cis_str_view_t){(const char *)encrypted_material, sizeof(encrypted_material)};
    key_record.private_material_nonce = (cis_str_view_t){(const char *)nonce, sizeof(nonce)};
    key_record.private_material_tag = (cis_str_view_t){(const char *)tag, sizeof(tag)};
    key_record.protection_key_id = view_of(protection_id);
    status = cis_key_repository_insert(txn, &key_record, &error);
    if (status != CIS_OK) goto cleanup;

    /* 创建根签发实例并验证生命周期比较交换，过期 expected_state 不得成功。 */
    memset(&issuer, 0, sizeof(issuer));
    issuer.issuer_instance_id = view_of(issuer_id);
    issuer.instance_name = view_of("MariaDB integration root");
    issuer.instance_type = view_of("ROOT");
    issuer.lifecycle_state = view_of("DRAFT");
    issuer.signing_key_id = view_of(key_id);
    status = cis_issuer_repository_insert_instance(txn, &issuer, &error);
    if (status != CIS_OK) goto cleanup;
    status = cis_issuer_repository_update_instance_state(
        txn, view_of(issuer_id), view_of("DRAFT"), view_of("KEY_READY"), &error);
    if (status != CIS_OK) goto cleanup;
    /* 旧 expected_state 对合法迁移也必须触发 CAS 冲突。 */
    status = cis_issuer_repository_update_instance_state(
        txn, view_of(issuer_id), view_of("DRAFT"), view_of("KEY_READY"), &error);
    if (status != CIS_ERR_CONFLICT) {
        error.code = CIS_ERR_INTEGRITY;
        (void)snprintf(error.message_key, sizeof(error.message_key), "%s",
                       "issuance.integration.state_cas_not_enforced");
        goto cleanup;
    }
    memset(&error, 0, sizeof(error));
    /* 写入完整公开证书记录，随后绑定为签发实例自己的签发证书。 */
    memset(&certificate, 0, sizeof(certificate));
    certificate.certificate_id = view_of(certificate_id);
    certificate.certificate_kind = view_of("ISSUER_ROOT");
    certificate.issuer_instance_id = view_of(issuer_id);
    certificate.serial_number = (cis_bytes_view_t){serial, sizeof(serial)};
    certificate.subject_dn_der = (cis_bytes_view_t){subject_dn, sizeof(subject_dn)};
    certificate.issuer_dn_der = (cis_bytes_view_t){subject_dn, sizeof(subject_dn)};
    certificate.not_before_unix = 1700000000U;
    certificate.not_after_unix = 1700086400U;
    certificate.signature_algorithm = view_of("SM2_WITH_SM3");
    certificate.public_key_algorithm = view_of("SM2");
    certificate.subject_key_id = view_of(key_id);
    certificate.signing_key_id = view_of(key_id);
    certificate.public_key_fingerprint = (cis_bytes_view_t){public_fingerprint, sizeof(public_fingerprint)};
    certificate.certificate_fingerprint = (cis_bytes_view_t){certificate_fingerprint, sizeof(certificate_fingerprint)};
    certificate.certificate_der = (cis_bytes_view_t){certificate_der, sizeof(certificate_der)};
    certificate.lifecycle_state = view_of("ACTIVE");
    status = cis_certificate_repository_insert(txn, &certificate, &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_set_instance_certificate(
            txn, view_of(issuer_id), view_of(certificate_id), &error);
    if (status != CIS_OK) goto cleanup;

    /* 只有完成签发证书绑定后才能激活签发实例。 */
    status = cis_issuer_repository_update_instance_state(
        txn, view_of(issuer_id), view_of("KEY_READY"), view_of("ACTIVE"), &error);
    if (status != CIS_OK) goto cleanup;

    /* 创建并发布不可变签发配置版本，再绑定签发实例和签名 KEY-ID。 */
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
    status = cis_issuer_repository_insert_profile(txn, &profile, &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_insert_profile_version(txn, &version, &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_publish_profile_version(txn, view_of(version_id), &error);
    if (status == CIS_OK)
        status = cis_issuer_repository_bind_profile_key(
            txn, view_of(version_id), view_of(issuer_id), view_of(key_id), &error);
    if (status != CIS_OK) goto cleanup;

    status = cis_db_txn_commit(txn, &error);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status != CIS_OK) goto cleanup;

    /* 新事务重新读取，确保签发实例、发布版本和证书记录可持久化查询。 */
    if (cis_db_txn_begin(db, &read_options, &txn, &error) != CIS_OK)
        goto cleanup;
    memset(&loaded_issuer, 0, sizeof(loaded_issuer));
    status = cis_issuer_repository_find_instance(txn, view_of(issuer_id), &loaded_issuer, &error);
    if (status != CIS_OK || !issuer_record_matches(&loaded_issuer, issuer_id, key_id, certificate_id)) {
        if (status == CIS_OK) error.code = CIS_ERR_INTEGRITY;
        goto cleanup;
    }
    memset(&loaded_version, 0, sizeof(loaded_version));
    status = cis_issuer_repository_find_profile_version(txn, view_of(version_id), &loaded_version, &error);
    if (status != CIS_OK || loaded_version.record.lifecycle_state.len != 9U ||
        memcmp(loaded_version.record.lifecycle_state.data, "PUBLISHED", 9U) != 0) {
        if (status == CIS_OK) error.code = CIS_ERR_INTEGRITY;
        goto cleanup;
    }
    memset(&loaded_certificate, 0, sizeof(loaded_certificate));
    status = cis_certificate_repository_find(txn, view_of(certificate_id), &loaded_certificate, &error);
    if (status != CIS_OK || loaded_certificate.record.certificate_der.len != sizeof(certificate_der) ||
        memcmp(loaded_certificate.record.certificate_der.data, certificate_der, sizeof(certificate_der)) != 0) {
        if (status == CIS_OK) error.code = CIS_ERR_INTEGRITY;
        goto cleanup;
    }
    memset(&loaded_by_serial, 0, sizeof(loaded_by_serial));
    status = cis_certificate_repository_find_by_serial(
        txn, view_of(issuer_id), (cis_bytes_view_t){serial, sizeof(serial)},
        &loaded_by_serial, &error);
    if (status != CIS_OK || loaded_by_serial.record.certificate_fingerprint.len != 32U ||
        memcmp(loaded_by_serial.record.certificate_fingerprint.data,
               certificate_fingerprint, sizeof(certificate_fingerprint)) != 0) {
        if (status == CIS_OK) error.code = CIS_ERR_INTEGRITY;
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
    else puts("Issuance repository integration: OK");
    return result;
}
