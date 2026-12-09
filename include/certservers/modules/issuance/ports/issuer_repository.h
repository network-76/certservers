/* 中文接口说明：签发实例与不可变签发配置 Repository；私钥只通过 KEY-ID 引用。 */
#ifndef CERTSERVERS_MODULES_ISSUANCE_PORTS_ISSUER_REPOSITORY_H
#define CERTSERVERS_MODULES_ISSUANCE_PORTS_ISSUER_REPOSITORY_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/common/string.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_str_view_t issuer_instance_id;
    cis_str_view_t instance_name;
    cis_str_view_t instance_type;
    cis_str_view_t lifecycle_state;
    cis_str_view_t parent_issuer_instance_id;
    cis_str_view_t signing_key_id;
    cis_str_view_t issuer_certificate_id;
} cis_issuer_instance_record_t;

typedef struct {
    cis_issuer_instance_record_t record;
    char issuer_instance_id[37];
    char instance_name[129];
    char instance_type[17];
    char lifecycle_state[25];
    char parent_issuer_instance_id[37];
    char signing_key_id[37];
    char issuer_certificate_id[37];
} cis_issuer_instance_record_buffer_t;

/* 插入根/下级签发实例元数据；实例必须先有 ACTIVE 的软件签名密钥。 */
cis_status_t cis_issuer_repository_insert_instance(
    cis_db_txn_t *txn, const cis_issuer_instance_record_t *record,
    cis_error_t *error);
/* 按稳定实例 ID 查询签发实例及其 KEY-ID/证书引用。 */
cis_status_t cis_issuer_repository_find_instance(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_issuer_instance_record_buffer_t *out_record, cis_error_t *error);
/* 以期望状态比较并交换签发实例生命周期。 */
cis_status_t cis_issuer_repository_update_instance_state(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_str_view_t expected_state, cis_str_view_t new_state,
    cis_error_t *error);
/* 绑定实例自己的签发证书；一个签发实例只能绑定一张签发证书。 */
cis_status_t cis_issuer_repository_set_instance_certificate(
    cis_db_txn_t *txn, cis_str_view_t issuer_instance_id,
    cis_str_view_t certificate_id, cis_error_t *error);

typedef struct {
    cis_str_view_t issuer_profile_id;
    cis_str_view_t profile_name;
    cis_str_view_t lifecycle_state;
} cis_issuer_profile_record_t;

typedef struct {
    cis_issuer_profile_record_t record;
    char issuer_profile_id[37];
    char profile_name[129];
    char lifecycle_state[17];
} cis_issuer_profile_record_buffer_t;

typedef struct {
    cis_str_view_t issuer_profile_version_id;
    cis_str_view_t issuer_profile_id;
    uint32_t version_no;
    cis_str_view_t lifecycle_state;
    cis_str_view_t signature_algorithm;
    uint64_t default_validity_seconds;
    uint64_t max_validity_seconds;
    uint32_t key_usage_mask;
    uint32_t extended_key_usage_mask;
    cis_str_view_t serial_number_strategy;
    cis_str_view_t subject_policy_json;
    cis_str_view_t san_policy_json;
    cis_str_view_t crl_distribution_point_url;
    cis_str_view_t ocsp_responder_url;
} cis_issuer_profile_version_record_t;

typedef struct {
    cis_issuer_profile_version_record_t record;
    char issuer_profile_version_id[37];
    char issuer_profile_id[37];
    char lifecycle_state[17];
    char signature_algorithm[33];
    char serial_number_strategy[25];
    char subject_policy_json[4097];
    char san_policy_json[4097];
    char crl_distribution_point_url[513];
    char ocsp_responder_url[513];
} cis_issuer_profile_version_record_buffer_t;

/* 创建签发配置逻辑对象；名称在同一平台内唯一。 */
cis_status_t cis_issuer_repository_insert_profile(
    cis_db_txn_t *txn, const cis_issuer_profile_record_t *record,
    cis_error_t *error);
/* 插入不可变配置版本；仅 DRAFT 可创建，发布后禁止修改规则字段。 */
cis_status_t cis_issuer_repository_insert_profile_version(
    cis_db_txn_t *txn, const cis_issuer_profile_version_record_t *record,
    cis_error_t *error);
/* 按配置版本 ID 查询完整签发约束和 JSON 策略。 */
cis_status_t cis_issuer_repository_find_profile_version(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_issuer_profile_version_record_buffer_t *out_record,
    cis_error_t *error);
/* 将配置版本从 DRAFT 原子发布为 PUBLISHED；发布版本不可回写规则。 */
cis_status_t cis_issuer_repository_publish_profile_version(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_error_t *error);
/* 将一个配置版本绑定到唯一签发实例和其签名 KEY-ID。 */
cis_status_t cis_issuer_repository_bind_profile_key(
    cis_db_txn_t *txn, cis_str_view_t issuer_profile_version_id,
    cis_str_view_t issuer_instance_id, cis_str_view_t issuer_key_id,
    cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
