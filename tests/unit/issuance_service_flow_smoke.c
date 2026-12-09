/* 中文单元测试：使用受控依赖替身覆盖签发编排、文件清理和未知提交结果。 */
#include "certservers/modules/issuance/application/issuance_service.h"
#include <stdio.h>
#include <string.h>

struct cis_db { int unused; };
struct cis_db_txn { int id; };
typedef struct {
    cis_status_t store_status;
    cis_status_t insert_status;
    cis_status_t write_commit_status;
    int begin_count;
    int commit_count;
    int rollback_count;
    int destroy_count;
    int store_count;
    int remove_count;
    int insert_count;
    int after_count;
    int audit_count;
} issuance_test_state_t;

static issuance_test_state_t test_state;
static struct cis_db fake_database;
static cis_crypto_engine_t fake_crypto;
static cis_key_service_t fake_key_service;
static struct cis_db_txn test_txns[4];
static const uint8_t subject_der[] = {0x30U, 0x00U};
static const uint8_t public_der[] = {0x30U, 0x01U};
static const uint8_t certificate_der[] = {0x30U, 0x03U, 0x02U, 0x01U};
static const char key_id[] = "123e4567-e89b-42d3-a456-426614174000";
static const char certificate_id[] = "123e4567-e89b-42d3-a456-426614174001";
static const char issuer_id[] = "123e4567-e89b-42d3-a456-426614174002";

/* 创建测试事务句柄，记录应用服务是否按阶段开启事务。 */
cis_status_t cis_db_txn_begin(cis_db_t *db, const cis_db_txn_options_t *options,
    cis_db_txn_t **out_txn, cis_error_t *error)
{
    (void)db; (void)options; (void)error;
    if (test_state.begin_count >= 4) return CIS_ERR_RESOURCE_EXHAUSTED;
    test_txns[test_state.begin_count].id = test_state.begin_count;
    *out_txn = &test_txns[test_state.begin_count++];
    return CIS_OK;
}
/* 模拟第二个（证书登记）事务的提交结果。 */
cis_status_t cis_db_txn_commit(cis_db_txn_t *txn, cis_error_t *error)
{
    (void)txn; (void)error;
    ++test_state.commit_count;
    if (test_state.commit_count == 2) return test_state.write_commit_status;
    return CIS_OK;
}
/* 记录失败路径上的事务回滚。 */
cis_status_t cis_db_txn_rollback(cis_db_txn_t *txn, cis_error_t *error)
{
    (void)txn; (void)error;
    ++test_state.rollback_count;
    return CIS_OK;
}
/* 记录事务对象释放，防止应用服务遗留连接租约。 */
void cis_db_txn_destroy(cis_db_txn_t *txn) { (void)txn; ++test_state.destroy_count; }

/* 提供已登记的 ACTIVE SM2 签名密钥元数据；测试不解封真实私钥。 */
cis_status_t cis_key_service_load_record(cis_db_txn_t *txn, cis_str_view_t id,
    cis_key_repository_find_fn find_record, cis_key_record_buffer_t *out,
    cis_error_t *error)
{
    static const char algorithm[] = "SM2";
    static const char active[] = "ACTIVE";
    (void)txn; (void)find_record; (void)error;
    memset(out, 0, sizeof(*out));
    out->record.key_id = id;
    out->record.algorithm = (cis_str_view_t){algorithm, sizeof(algorithm)-1U};
    out->record.lifecycle_state = (cis_str_view_t){active, sizeof(active)-1U};
    out->record.public_material = (cis_str_view_t){public_der, sizeof(public_der)};
    return CIS_OK;
}
/* 模拟密钥模块受控签发，输出固定 DER 供应用层验证持久化编排。 */
cis_status_t cis_key_service_issue_sm2_certificate(cis_key_service_t *service,
    cis_str_view_t id, cis_key_record_buffer_t *record,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *output, cis_error_t *error)
{
    (void)service; (void)id; (void)record; (void)request; (void)error;
    if (output->capacity < sizeof(certificate_der)) return CIS_ERR_BUFFER_TOO_SMALL;
    memcpy(output->data, certificate_der, sizeof(certificate_der));
    output->len = sizeof(certificate_der);
    return CIS_OK;
}
/* 模拟严格 CSR 检查器，输出规范化 Subject 与 SM2 公钥。 */
static cis_status_t fake_inspect_sm2_csr(void *context,
    cis_bytes_view_t csr, cis_crypto_csr_info_t *info, cis_error_t *error)
{
    (void)context; (void)csr; (void)error;
    memcpy(info->subject_der.data, subject_der, sizeof(subject_der));
    info->subject_der.len = sizeof(subject_der);
    memcpy(info->public_key_der.data, public_der, sizeof(public_der));
    info->public_key_der.len = sizeof(public_der);
    info->subject_alt_name_extension_der.len = 0U;
    info->public_key_algorithm = CIS_CRYPTO_KEY_ALGORITHM_SM2;
    return CIS_OK;
}
/* 模拟 SM3 摘要提供者，确保应用服务对公钥和证书分别计算指纹。 */
static cis_status_t fake_sm3_digest(void *context,
    cis_bytes_view_t input, cis_mut_bytes_t *digest, cis_error_t *error)
{
    size_t i;
    (void)context; (void)input; (void)error;
    if (digest->capacity < 32U) return CIS_ERR_BUFFER_TOO_SMALL;
    for (i = 0U; i < 32U; ++i) digest->data[i] = (uint8_t)(i + 1U);
    digest->len = 32U;
    return CIS_OK;
}
/* Repository 回调占位；实际密钥读取由上面的应用服务替身提供。 */
static cis_status_t find_key(cis_db_txn_t *txn, cis_str_view_t id,
    cis_key_record_buffer_t *record, cis_error_t *error)
{
    (void)txn; (void)id; (void)record; (void)error;
    return CIS_ERR_NOT_FOUND;
}
/* 验证应用服务把当前签发请求交给签发实例策略检查。 */
static cis_status_t check_issuer(void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request, cis_error_t *error)
{
    (void)context; (void)txn; (void)request; (void)error;
    return CIS_OK;
}
/* 测试策略层接受已经通过密码学验证的 CSR。 */
static cis_status_t validate_csr(void *context,
    const cis_crypto_csr_info_t *info, cis_error_t *error)
{
    (void)context; (void)info; (void)error;
    return CIS_OK;
}
/* 模拟文件存储；按测试场景返回成功或确定失败。 */
static cis_status_t store_certificate(void *context, cis_str_view_t id,
    cis_bytes_view_t der, cis_error_t *error)
{
    (void)context; (void)id; (void)der; (void)error;
    ++test_state.store_count;
    return test_state.store_status;
}
/* 确定性数据库失败时，确认应用服务清理已保存的孤立证书文件。 */
static cis_status_t remove_certificate(void *context, cis_str_view_t id,
    cis_error_t *error)
{
    (void)context; (void)id; (void)error;
    ++test_state.remove_count;
    return CIS_OK;
}
/* 验证 Repository 收到完整公开证书记录。 */
static cis_status_t insert_certificate(cis_db_txn_t *txn,
    const cis_certificate_record_t *record, cis_error_t *error)
{
    (void)txn; (void)error;
    ++test_state.insert_count;
    if (record->certificate_der.len != sizeof(certificate_der) ||
        record->certificate_fingerprint.len != 32U) return CIS_ERR_INTEGRITY;
    return test_state.insert_status;
}
/* 记录签发实例证书绑定等同事务后处理回调。 */
static cis_status_t after_insert(void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request,
    const cis_certificate_record_t *record, cis_error_t *error)
{
    (void)context; (void)txn; (void)request; (void)record; (void)error;
    ++test_state.after_count;
    return CIS_OK;
}
/* 记录成功审计与证书登记处于同一数据库事务。 */
static cis_status_t record_audit(void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request, cis_bytes_view_t fingerprint,
    cis_error_t *error)
{
    (void)context; (void)txn; (void)request; (void)error;
    if (fingerprint.len != 32U) return CIS_ERR_INTEGRITY;
    ++test_state.audit_count;
    return CIS_OK;
}
/* 运行一个签发场景，并检查文件与数据库结果未知时的不同补偿策略。 */
static cis_status_t run_issue(cis_mut_bytes_t *output, cis_error_t *error)
{
    static const uint8_t csr[] = {0x30U, 0x00U};
    static const uint8_t serial[] = {0x01U};
    cis_issuance_request_t request;
    memset(&request, 0, sizeof(request));
    request.certificate_id = (cis_str_view_t){certificate_id, 36U};
    request.certificate_kind = (cis_str_view_t){"ISSUER_ROOT", 11U};
    request.issuer_instance_id = (cis_str_view_t){issuer_id, 36U};
    request.issuer_key_id = (cis_str_view_t){key_id, 36U};
    request.issuer_subject_dn_der = (cis_bytes_view_t){subject_der, sizeof(subject_der)};
    request.subject_key_id = (cis_str_view_t){key_id, 36U};
    request.csr_der = (cis_bytes_view_t){csr, sizeof(csr)};
    request.serial_number = (cis_bytes_view_t){serial, sizeof(serial)};
    request.not_before_unix = 100U;
    request.not_after_unix = 200U;
    request.key_usage_flags = CIS_CRYPTO_X509_KU_DIGITAL_SIGNATURE |
                              CIS_CRYPTO_X509_KU_KEY_CERT_SIGN;
    request.is_ca = 1U;
    request.path_length = 0;
    return cis_issuance_service_issue_sm2(&fake_database,
        &fake_crypto, &fake_key_service,
        find_key, insert_certificate, store_certificate, remove_certificate,
        check_issuer, validate_csr, after_insert, record_audit,
        &test_state, &test_state, &request, output, error);
}
/* 覆盖成功、存储失败、数据库确定失败及提交结果未知四条核心路径。 */
int main(void)
{
    uint8_t output_bytes[16384];
    cis_mut_bytes_t output = {output_bytes, sizeof(output_bytes), 0U};
    cis_error_t error = {0};
    cis_status_t status;
    memset(&test_state, 0, sizeof(test_state));
    fake_crypto.inspect_sm2_csr = fake_inspect_sm2_csr;
    fake_crypto.sm3_digest = fake_sm3_digest;
    test_state.write_commit_status = CIS_OK;
    status = run_issue(&output, &error);
    if (status != CIS_OK || test_state.store_count != 1 ||
        test_state.insert_count != 1 || test_state.after_count != 1 ||
        test_state.audit_count != 1 || test_state.remove_count != 0 ||
        test_state.begin_count != 2 || test_state.destroy_count != 2) return 1;

    memset(&test_state, 0, sizeof(test_state));
    test_state.write_commit_status = CIS_OK;
    test_state.insert_status = CIS_ERR_CONFLICT;
    output.len = 0U;
    status = run_issue(&output, &error);
    if (status != CIS_ERR_CONFLICT || test_state.rollback_count != 1 ||
        test_state.remove_count != 1 || output.len != 0U) return 2;

    memset(&test_state, 0, sizeof(test_state));
    test_state.write_commit_status = CIS_ERR_OUTCOME_UNKNOWN;
    output.len = 0U;
    status = run_issue(&output, &error);
    if (status != CIS_ERR_OUTCOME_UNKNOWN || test_state.remove_count != 0 ||
        output.len == 0U) return 3;

    memset(&test_state, 0, sizeof(test_state));
    test_state.store_status = CIS_ERR_DEPENDENCY_UNAVAILABLE;
    test_state.write_commit_status = CIS_OK;
    output.len = 0U;
    status = run_issue(&output, &error);
    if (status != CIS_ERR_DEPENDENCY_UNAVAILABLE ||
        test_state.begin_count != 1 || test_state.insert_count != 0 ||
        test_state.remove_count != 0 || output.len != 0U) return 4;
    (void)printf("issuance service orchestration and recovery contract ready\n");
    return 0;
}
