/* 中文应用接口：密钥生成用例；应用服务拥有业务校验，Repository 借用调用方事务。 */
#ifndef CERTSERVERS_MODULES_KEY_APPLICATION_KEY_SERVICE_H
#define CERTSERVERS_MODULES_KEY_APPLICATION_KEY_SERVICE_H
#include "certservers/modules/key/ports/key_repository.h"
#include "certservers/modules/key/ports/key_protection.h"
#include "certservers/modules/key/ports/key_identifier.h"
#include "certservers/modules/key/ports/online_protector.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef cis_status_t (*cis_key_repository_find_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_record_buffer_t *out_record, cis_error_t *error);
typedef cis_status_t (*cis_key_destroy_precondition_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id, cis_error_t *error);
typedef cis_status_t (*cis_key_repository_destroy_fn)(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_str_view_t expected_state, cis_error_t *error);

typedef struct {
    cis_crypto_engine_t *crypto;
    cis_online_protector_t *online_protector;
    cis_str_view_t online_protection_key_id;
} cis_key_service_t;

/* 密钥准备对象的内部视图指向自身缓冲区；不得按值复制，使用后必须 clear。 */
typedef struct {
    cis_key_id_text_t key_id;
    char owner_object_type[49];
    char owner_object_id[129];
    char protection_key_id[37];
    uint8_t public_material[1024];
    uint8_t encrypted_private_material[4096];
    uint8_t private_material_nonce[12];
    uint8_t private_material_tag[16];
    cis_key_record_t record;
} cis_key_prepared_t;

/* 在无数据库事务状态下生成 KEY-ID、SM2 密钥并完成在线加密保护。 */
cis_status_t cis_key_service_prepare_software_sm2(
    cis_key_service_t *service, cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_prepared_t *out_prepared, cis_error_t *error);
/* 完整创建用例：先在事务外生成并保护密钥，再在短事务中登记元数据。
 * 若提交结果未知，out_key_id 仍保留生成的 KEY-ID，供调用方核对数据库状态。 */
cis_status_t cis_key_service_create_software_sm2(
    cis_db_t *database, cis_key_service_t *service,
    cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_key_id_text_t *out_key_id, cis_error_t *error);
/* 在调用方事务中仅登记已准备好的密钥元数据；不执行密码操作。 */
cis_status_t cis_key_service_persist_prepared(
    cis_db_txn_t *txn, cis_key_repository_insert_fn insert_record,
    const cis_key_prepared_t *prepared, cis_error_t *error);
/* 清除准备对象中的密文、公钥和所有内部视图。 */
void cis_key_service_prepared_clear(cis_key_prepared_t *prepared);

/* 在短只读事务中查询密钥记录；调用方结束事务后再执行密码操作。 */
cis_status_t cis_key_service_load_record(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_repository_find_fn find_record,
    cis_key_record_buffer_t *out_record, cis_error_t *error);
/* 对已加载的 ACTIVE 软件签名密钥执行解封和 SM2 签名；完成后清理并清空记录缓冲区。 */
cis_status_t cis_key_service_sign_loaded(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t message,
    cis_mut_bytes_t *signature, cis_error_t *error);
/* 使用已加载的软件签名密钥创建 SM2 CSR；Subject/SAN DER 必须由上层策略校验。 */
cis_status_t cis_key_service_create_sm2_csr(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t subject_der,
    cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error);
/* 使用已加载的软件签发者密钥生成 X.509 v3 证书；私钥只在密钥模块受控内存中解封。 */
cis_status_t cis_key_service_issue_sm2_certificate(
    cis_key_service_t *service, cis_str_view_t issuer_key_id,
    cis_key_record_buffer_t *issuer_record,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error);
/* 使用已加载密钥记录中的公开材料验签；不需要数据库事务或解封私钥。 */
cis_status_t cis_key_service_verify_loaded(
    cis_key_service_t *service, cis_str_view_t key_id,
    cis_key_record_buffer_t *record, cis_bytes_view_t message,
    cis_bytes_view_t signature, cis_error_t *error);
/* 清理密钥查询缓冲区中的加密私钥材料和元数据。 */
void cis_key_service_record_clear(cis_key_record_buffer_t *record);

/* 执行软件密钥销毁前置检查并清除私钥密文；检查必须覆盖证书、任务、全部备份和恢复路径。
 * 授权、二次验证及审计由调用方在同一事务中完成。 */
cis_status_t cis_key_service_destroy_software(
    cis_db_txn_t *txn, cis_str_view_t key_id,
    cis_key_repository_find_fn find_record,
    cis_key_destroy_precondition_fn check_preconditions,
    cis_key_repository_destroy_fn destroy_material,
    cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
