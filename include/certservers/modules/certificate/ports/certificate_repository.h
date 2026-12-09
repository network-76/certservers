/* 中文接口说明：X.509 证书元数据与 DER Repository；不保存任何私钥材料。 */
#ifndef CERTSERVERS_MODULES_CERTIFICATE_PORTS_CERTIFICATE_REPOSITORY_H
#define CERTSERVERS_MODULES_CERTIFICATE_PORTS_CERTIFICATE_REPOSITORY_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/common/string.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_str_view_t certificate_id;
    cis_str_view_t certificate_kind;
    cis_str_view_t issuer_instance_id;
    cis_bytes_view_t serial_number;
    cis_bytes_view_t subject_dn_der;
    cis_bytes_view_t issuer_dn_der;
    uint64_t not_before_unix;
    uint64_t not_after_unix;
    cis_str_view_t signature_algorithm;
    cis_str_view_t public_key_algorithm;
    cis_str_view_t subject_key_id;
    cis_str_view_t signing_key_id;
    cis_bytes_view_t public_key_fingerprint;
    cis_bytes_view_t certificate_fingerprint;
    cis_bytes_view_t certificate_der;
    cis_str_view_t lifecycle_state;
} cis_certificate_record_t;

typedef struct {
    cis_certificate_record_t record;
    char certificate_id[37];
    char certificate_kind[33];
    char issuer_instance_id[37];
    uint8_t serial_number[20];
    uint8_t subject_dn_der[2048];
    uint8_t issuer_dn_der[2048];
    char signature_algorithm[33];
    char public_key_algorithm[17];
    char subject_key_id[37];
    char signing_key_id[37];
    uint8_t public_key_fingerprint[32];
    uint8_t certificate_fingerprint[32];
    uint8_t certificate_der[16384];
    char lifecycle_state[25];
} cis_certificate_record_buffer_t;

/* 插入完整 X.509 证书记录；唯一约束由数据库保证，事务由调用方拥有。 */
typedef cis_status_t (*cis_certificate_repository_insert_fn)(
    cis_db_txn_t *txn, const cis_certificate_record_t *record,
    cis_error_t *error);
cis_status_t cis_certificate_repository_insert(
    cis_db_txn_t *txn, const cis_certificate_record_t *record,
    cis_error_t *error);
/* 按证书 ID 查询 DER 和非敏感元数据；返回缓冲区由调用方安全清理。 */
cis_status_t cis_certificate_repository_find(
    cis_db_txn_t *txn, cis_str_view_t certificate_id,
    cis_certificate_record_buffer_t *out_record, cis_error_t *error);
/* 按签发实例和序列号查询证书，供签发幂等核对和重复序列号检查。 */
cis_status_t cis_certificate_repository_find_by_serial(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_bytes_view_t serial_number,
    cis_certificate_record_buffer_t *out_record, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
