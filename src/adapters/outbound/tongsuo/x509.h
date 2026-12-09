/* 私有铜锁 X.509 适配接口；不暴露到业务模块公共 API。 */
#ifndef CIS_TONGSUO_X509_INTERNAL_H
#define CIS_TONGSUO_X509_INTERNAL_H
#include "certservers/modules/crypto/ports/crypto_engine.h"

/* 使用给定 SM2 私钥和规范化 Subject/SAN DER 创建 CSR。 */
cis_status_t cis_tongsuo_create_sm2_csr(
    void *context, cis_bytes_view_t private_der, cis_bytes_view_t subject_der,
    cis_bytes_view_t subject_alt_name_extension_der,
    cis_mut_bytes_t *csr_der, cis_error_t *error);
/* 严格解析 CSR、验证自签名并提取 Subject、公钥和 SAN。 */
cis_status_t cis_tongsuo_inspect_sm2_csr(
    void *context, cis_bytes_view_t csr_der, cis_crypto_csr_info_t *out_info,
    cis_error_t *error);
/* 根据受策略约束的请求生成 SM2/SM3 X.509 v3 证书。 */
cis_status_t cis_tongsuo_issue_x509_sm2(
    void *context, cis_bytes_view_t issuer_private_der,
    const cis_crypto_x509_issue_request_t *request,
    cis_mut_bytes_t *certificate_der, cis_error_t *error);
/* 验证单张证书由指定签发者证书签名。 */
cis_status_t cis_tongsuo_verify_x509_signature(
    void *context, cis_bytes_view_t certificate_der,
    cis_bytes_view_t issuer_certificate_der, cis_error_t *error);
/* 验证叶到根的完整证书链及根信任锚约束。 */
cis_status_t cis_tongsuo_verify_x509_chain(
    void *context, const cis_bytes_view_t *chain_der, size_t chain_count,
    cis_error_t *error);
#endif
