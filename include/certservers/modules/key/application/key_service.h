/* 中文应用接口：密钥生成用例；应用服务拥有业务校验，Repository 借用调用方事务。 */
#ifndef CERTSERVERS_MODULES_KEY_APPLICATION_KEY_SERVICE_H
#define CERTSERVERS_MODULES_KEY_APPLICATION_KEY_SERVICE_H
#include "certservers/modules/key/ports/key_repository.h"
#include "certservers/modules/key/ports/key_protection.h"
#include "certservers/modules/key/ports/online_protector.h"
#ifdef __cplusplus
extern "C" {
#endif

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

#ifdef __cplusplus
}
#endif
#endif
