/* 中文应用接口：SM2 CSR 校验、签发策略回调、X.509 v3 生成与证书登记。 */
#ifndef CERTSERVERS_MODULES_ISSUANCE_APPLICATION_ISSUANCE_SERVICE_H
#define CERTSERVERS_MODULES_ISSUANCE_APPLICATION_ISSUANCE_SERVICE_H

#include "certservers/modules/certificate/ports/certificate_repository.h"
#include "certservers/modules/crypto/ports/crypto_engine.h"
#include "certservers/modules/key/application/key_service.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_str_view_t certificate_id;
    cis_str_view_t certificate_kind;
    cis_str_view_t issuer_instance_id;
    cis_str_view_t issuer_key_id;
    cis_bytes_view_t issuer_certificate_der;
    const cis_bytes_view_t *issuer_certificate_chain;
    size_t issuer_certificate_chain_count;
    cis_bytes_view_t issuer_subject_dn_der;
    cis_str_view_t subject_key_id;
    cis_bytes_view_t csr_der;
    cis_bytes_view_t serial_number;
    uint64_t not_before_unix;
    uint64_t not_after_unix;
    uint32_t key_usage_flags;
    uint32_t extended_key_usage_flags;
    uint8_t is_ca;
    int32_t path_length;
} cis_issuance_request_t;

/* 在只读事务中确认签发实例、配置版本和签发 KEY-ID 均可用于当前签发。 */
typedef cis_status_t (*cis_issuance_issuer_check_fn)(
    void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request, cis_error_t *error);
/* 检查已验证 CSR 的 Subject、SAN、公钥算法和模板/签发配置约束。 */
typedef cis_status_t (*cis_issuance_csr_policy_fn)(
    void *context, const cis_crypto_csr_info_t *csr_info,
    cis_error_t *error);
/* 在数据库写事务前原子保存公开证书 DER；该文件可由证书 ID 幂等核对。 */
typedef cis_status_t (*cis_issuance_certificate_store_fn)(
    void *context, cis_str_view_t certificate_id,
    cis_bytes_view_t certificate_der, cis_error_t *error);
/* 确定性失败时清理已写入但未登记的文件；提交结果未知时不得调用。 */
typedef cis_status_t (*cis_issuance_certificate_remove_fn)(
    void *context, cis_str_view_t certificate_id, cis_error_t *error);
/* 在证书登记事务中完成签发实例证书绑定或其他必要的签发后处理。 */
typedef cis_status_t (*cis_issuance_after_insert_fn)(
    void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request,
    const cis_certificate_record_t *certificate, cis_error_t *error);
/* 在证书记录同一事务中写入签发成功审计事件。 */
typedef cis_status_t (*cis_issuance_audit_fn)(
    void *context, cis_db_txn_t *txn,
    const cis_issuance_request_t *request,
    cis_bytes_view_t certificate_fingerprint, cis_error_t *error);

/* 完整单证书签发用例：
 * 先在短只读事务校验签发实例并加载签发密钥；事务结束后验证 CSR、执行策略检查和 SM2 签名；
 * 最后在单个写事务中登记证书、执行后处理并写入审计。提交结果未知时保留输出 DER 供核对。 */
cis_status_t cis_issuance_service_issue_sm2(
    cis_db_t *database, cis_crypto_engine_t *crypto,
    cis_key_service_t *key_service,
    cis_key_repository_find_fn find_key_record,
    cis_certificate_repository_insert_fn insert_certificate,
    cis_issuance_certificate_store_fn store_certificate,
    cis_issuance_certificate_remove_fn remove_certificate,
    cis_issuance_issuer_check_fn check_issuer,
    cis_issuance_csr_policy_fn validate_csr,
    cis_issuance_after_insert_fn after_insert,
    cis_issuance_audit_fn record_audit, void *callback_context,
    void *certificate_storage_context,
    const cis_issuance_request_t *request,
    cis_mut_bytes_t *out_certificate_der, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
