/* 私有铜锁 X.509 适配接口；不暴露到业务模块公共 API。 */
#ifndef CIS_TONGSUO_X509_INTERNAL_H
#define CIS_TONGSUO_X509_INTERNAL_H
#include "certservers/modules/crypto/ports/crypto_engine.h"

cis_status_t cis_tongsuo_create_sm2_csr(
    void *context, cis_bytes_view_t private_der, cis_bytes_view_t subject_der,
    cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error);
cis_status_t cis_tongsuo_inspect_sm2_csr(
    void *context, cis_bytes_view_t csr_der, cis_crypto_csr_info_t *out_info,
    cis_error_t *error);
cis_status_t cis_tongsuo_issue_x509_sm2(
    void *context, cis_bytes_view_t issuer_private_der,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error);
cis_status_t cis_tongsuo_verify_x509_signature(
    void *context, cis_bytes_view_t certificate_der,
    cis_bytes_view_t issuer_certificate_der, cis_error_t *error);
cis_status_t cis_tongsuo_verify_x509_chain(
    void *context, const cis_bytes_view_t *chain_der, size_t chain_count,
    cis_error_t *error);
#endif
