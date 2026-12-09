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

/* 按调用方提供的唯一 KEY-ID 生成软件 SM2 密钥并加密私钥后写入事务。 */
cis_status_t cis_key_service_generate_software_sm2(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_error_t *error);

/* 由服务端生成 UUIDv4 KEY-ID，再执行软件 SM2 密钥创建；申请人不指定密钥编号。 */
cis_status_t cis_key_service_generate_software_sm2_auto(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_crypto_key_usage_t usage,
    cis_str_view_t owner_object_type, cis_str_view_t owner_object_id,
    cis_key_repository_insert_fn insert_record,
    cis_key_id_text_t *out_key_id, cis_error_t *error);

/* 对 ACTIVE 软件签名密钥执行受控解封和 SM2 签名；私钥只在调用期间驻留内存。 */
cis_status_t cis_key_service_sign(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_key_repository_find_fn find_record,
    cis_bytes_view_t message, cis_mut_bytes_t *signature, cis_error_t *error);

/* 使用密钥记录中的公开材料验证 SM2 签名，不解封私钥。 */
cis_status_t cis_key_service_verify(
    cis_key_service_t *service, cis_db_txn_t *txn,
    cis_str_view_t key_id, cis_key_repository_find_fn find_record,
    cis_bytes_view_t message, cis_bytes_view_t signature, cis_error_t *error);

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
