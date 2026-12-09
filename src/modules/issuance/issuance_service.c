/* 中文模块说明：SM2 CSR 验证、签发策略执行、X.509 证书生成和事务化证书登记。 */
#include "certservers/modules/issuance/application/issuance_service.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* 清除 CSR、指纹和证书输出缓冲区中的临时材料。 */
static void issuance_service_wipe(void *buffer, size_t length)
{
    volatile uint8_t *bytes = (volatile uint8_t *)buffer;
    size_t i;
    for (i = 0U; i < length; ++i) bytes[i] = 0U;
}

/* 设置不包含 CSR、证书或密钥内容的稳定错误键。 */
static void issuance_service_error(cis_error_t *error,
                                   cis_status_t status, const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 校验文本标识，不接受内嵌 NUL 或不完整 UUID。 */
static int issuance_service_text_valid(cis_str_view_t value, size_t length)
{
    return value.data != NULL && value.len == length &&
           memchr(value.data, '\0', value.len) == NULL;
}

/* 在应用用例内开启明确隔离级别的事务。 */
static cis_status_t issuance_service_begin(
    cis_db_t *database, int read_only, cis_db_txn_t **out_txn,
    cis_error_t *error)
{
    cis_db_txn_options_t options = {
        (uint8_t)(read_only != 0),
        CIS_DB_ISOLATION_READ_COMMITTED
    };
    *out_txn = NULL;
    return cis_db_txn_begin(database, &options, out_txn, error);
}

/* 回滚应用用例拥有的事务；Repository 不拥有事务提交权。 */
static void issuance_service_rollback(cis_db_txn_t *txn)
{
    cis_error_t ignored = {0};
    if (txn != NULL) {
        (void)cis_db_txn_rollback(txn, &ignored);
        cis_db_txn_destroy(txn);
    }
}

/* 执行单证书签发用例；密码运算和 DER 处理均不占用数据库事务。 */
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
    cis_mut_bytes_t *out_certificate_der, cis_error_t *error)
{
    uint8_t subject_der[CIS_CRYPTO_X509_SUBJECT_DER_MAX] = {0};
    uint8_t public_key_der[CIS_CRYPTO_X509_PUBLIC_KEY_DER_MAX] = {0};
    uint8_t san_der[CIS_CRYPTO_X509_SAN_EXTENSION_DER_MAX] = {0};
    uint8_t public_key_fingerprint[32] = {0};
    uint8_t certificate_fingerprint[32] = {0};
    cis_crypto_csr_info_t csr_info = {
        {subject_der, sizeof(subject_der), 0U},
        {public_key_der, sizeof(public_key_der), 0U},
        {san_der, sizeof(san_der), 0U},
        0
    };
    cis_key_record_buffer_t issuer_key_record;
    cis_key_record_buffer_t subject_key_record;
    cis_key_record_buffer_t *effective_subject_key_record = NULL;
    cis_crypto_x509_issue_request_t crypto_request;
    cis_certificate_record_t certificate_record;
    cis_mut_bytes_t public_digest = {
        public_key_fingerprint, sizeof(public_key_fingerprint), 0U
    };
    cis_mut_bytes_t certificate_digest = {
        certificate_fingerprint, sizeof(certificate_fingerprint), 0U
    };
    cis_db_txn_t *txn = NULL;
    cis_status_t status;
    int self_signed_root;
    int certificate_file_stored = 0;
    memset(&issuer_key_record, 0, sizeof(issuer_key_record));
    memset(&subject_key_record, 0, sizeof(subject_key_record));
    memset(&crypto_request, 0, sizeof(crypto_request));
    memset(&certificate_record, 0, sizeof(certificate_record));
    if (out_certificate_der != NULL) out_certificate_der->len = 0U;
    if (database == NULL || crypto == NULL || key_service == NULL ||
        find_key_record == NULL || insert_certificate == NULL ||
        store_certificate == NULL || remove_certificate == NULL ||
        check_issuer == NULL || validate_csr == NULL ||
        after_insert == NULL || record_audit == NULL || request == NULL ||
        out_certificate_der == NULL || out_certificate_der->data == NULL ||
        out_certificate_der->capacity == 0U ||
        !issuance_service_text_valid(request->certificate_id, 36U) ||
        !issuance_service_text_valid(request->issuer_instance_id, 36U) ||
        !issuance_service_text_valid(request->issuer_key_id, 36U) ||
        request->certificate_kind.data == NULL ||
        request->certificate_kind.len == 0U ||
        request->certificate_kind.len > 32U ||
        request->csr_der.data == NULL || request->csr_der.len == 0U ||
        request->serial_number.data == NULL || request->serial_number.len == 0U ||
        request->serial_number.len > 20U ||
        request->issuer_subject_dn_der.data == NULL ||
        request->issuer_subject_dn_der.len == 0U ||
        request->issuer_subject_dn_der.len > CIS_CRYPTO_X509_SUBJECT_DER_MAX ||
        (request->issuer_certificate_der.data == NULL &&
         request->issuer_certificate_der.len != 0U) ||
        (request->issuer_certificate_chain == NULL &&
         request->issuer_certificate_chain_count != 0U) ||
        (request->issuer_certificate_chain != NULL &&
         (request->issuer_certificate_chain_count == 0U ||
          request->issuer_certificate_chain_count > 16U)) ||
        request->not_before_unix == 0U ||
        request->not_after_unix <= request->not_before_unix ||
        request->not_before_unix > (uint64_t)INT64_MAX ||
        request->not_after_unix > (uint64_t)INT64_MAX ||
        (request->subject_key_id.data != NULL &&
         !issuance_service_text_valid(request->subject_key_id, 36U)) ||
        (request->subject_key_id.data == NULL &&
         request->subject_key_id.len != 0U) ||
        request->is_ca > 1U ||
        (request->is_ca == 0U && request->path_length != -1) ||
        (request->is_ca != 0U &&
         (request->key_usage_flags & CIS_CRYPTO_X509_KU_KEY_CERT_SIGN) == 0U)) {
        issuance_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "issuance.service.issue_invalid_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    self_signed_root = request->issuer_certificate_der.len == 0U;
    if (self_signed_root) {
        if (request->issuer_certificate_chain_count != 0U ||
            request->certificate_kind.len != 11U ||
            memcmp(request->certificate_kind.data, "ISSUER_ROOT", 11U) != 0 ||
            request->subject_key_id.data == NULL ||
            request->subject_key_id.len != request->issuer_key_id.len ||
            memcmp(request->subject_key_id.data, request->issuer_key_id.data,
                   request->issuer_key_id.len) != 0 || request->is_ca == 0U) {
            issuance_service_error(error, CIS_ERR_PERMISSION_DENIED,
                                   "issuance.service.self_signed_root_only");
            return CIS_ERR_PERMISSION_DENIED;
        }
    } else if (request->issuer_certificate_chain == NULL ||
        request->issuer_certificate_chain_count == 0U ||
        request->issuer_certificate_chain[0].data == NULL ||
        request->issuer_certificate_chain[0].len != request->issuer_certificate_der.len ||
        memcmp(request->issuer_certificate_chain[0].data,
               request->issuer_certificate_der.data,
               request->issuer_certificate_der.len) != 0) {
        issuance_service_error(error, CIS_ERR_INVALID_ARGUMENT,
                               "issuance.service.issuer_chain_invalid");
        return CIS_ERR_INVALID_ARGUMENT;
    }

    /* 第一阶段：短只读事务校验签发实例并加载签发密钥记录。 */
    status = issuance_service_begin(database, 1, &txn, error);
    if (status == CIS_OK)
        status = check_issuer(callback_context, txn, request, error);
    if (status == CIS_OK)
        status = cis_key_service_load_record(txn, request->issuer_key_id,
            find_key_record, &issuer_key_record, error);
    if (status == CIS_OK && request->subject_key_id.data != NULL &&
        (request->subject_key_id.len != request->issuer_key_id.len ||
         memcmp(request->subject_key_id.data, request->issuer_key_id.data,
                request->issuer_key_id.len) != 0))
        status = cis_key_service_load_record(txn, request->subject_key_id,
            find_key_record, &subject_key_record, error);
    if (status != CIS_OK) {
        issuance_service_rollback(txn);
        txn = NULL;
        goto cleanup;
    }
    status = cis_db_txn_commit(txn, error);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status != CIS_OK) goto cleanup;

    /* 第二阶段：验证签发者证书链；策略回调确认链根属于当前受信签发层级。 */
    if (!self_signed_root) {
        status = cis_crypto_engine_verify_x509_chain(crypto,
            request->issuer_certificate_chain,
            request->issuer_certificate_chain_count, error);
        if (status != CIS_OK) goto cleanup;
    }

    /* 第三阶段：验证 CSR 签名、公钥算法及 Subject/SAN 策略。 */
    status = cis_crypto_engine_inspect_sm2_csr(
        crypto, request->csr_der, &csr_info, error);
    if (status == CIS_OK)
        status = validate_csr(callback_context, &csr_info, error);
    if (status != CIS_OK) goto cleanup;
    if (request->subject_key_id.data != NULL) {
        effective_subject_key_record =
            (request->subject_key_id.len == request->issuer_key_id.len &&
             memcmp(request->subject_key_id.data, request->issuer_key_id.data,
                    request->issuer_key_id.len) == 0)
                ? &issuer_key_record : &subject_key_record;
        if (effective_subject_key_record->record.lifecycle_state.data == NULL ||
            effective_subject_key_record->record.lifecycle_state.len != 6U ||
            memcmp(effective_subject_key_record->record.lifecycle_state.data,
                   "ACTIVE", 6U) != 0 ||
            effective_subject_key_record->record.algorithm.data == NULL ||
            effective_subject_key_record->record.algorithm.len != 3U ||
            memcmp(effective_subject_key_record->record.algorithm.data, "SM2", 3U) != 0 ||
            effective_subject_key_record->record.public_material.data == NULL ||
            effective_subject_key_record->record.public_material.len !=
                csr_info.public_key_der.len ||
            memcmp(effective_subject_key_record->record.public_material.data,
                   csr_info.public_key_der.data, csr_info.public_key_der.len) != 0) {
            status = CIS_ERR_PERMISSION_DENIED;
            issuance_service_error(error, status,
                                   "issuance.service.subject_key_csr_mismatch");
            goto cleanup;
        }
    }
    if (self_signed_root &&
        (request->issuer_subject_dn_der.len != csr_info.subject_der.len ||
         memcmp(request->issuer_subject_dn_der.data, csr_info.subject_der.data,
                csr_info.subject_der.len) != 0)) {
        status = CIS_ERR_PERMISSION_DENIED;
        issuance_service_error(error, status, "issuance.service.root_subject_mismatch");
        goto cleanup;
    }

    /* 第三阶段：解封签发私钥并在密钥模块内部完成 X.509 签名。 */
    crypto_request.subject_der =
        (cis_bytes_view_t){csr_info.subject_der.data, csr_info.subject_der.len};
    crypto_request.public_key_der =
        (cis_bytes_view_t){csr_info.public_key_der.data, csr_info.public_key_der.len};
    crypto_request.subject_alt_name_extension_der =
        (cis_bytes_view_t){csr_info.subject_alt_name_extension_der.data,
                           csr_info.subject_alt_name_extension_der.len};
    crypto_request.issuer_certificate_der = request->issuer_certificate_der;
    crypto_request.serial_number = request->serial_number;
    crypto_request.not_before_unix = (int64_t)request->not_before_unix;
    crypto_request.not_after_unix = (int64_t)request->not_after_unix;
    crypto_request.key_usage_flags = request->key_usage_flags;
    crypto_request.extended_key_usage_flags = request->extended_key_usage_flags;
    crypto_request.is_ca = request->is_ca;
    crypto_request.path_length = request->path_length;
    status = cis_key_service_issue_sm2_certificate(
        key_service, request->issuer_key_id, &issuer_key_record,
        &crypto_request, out_certificate_der, error);
    if (status != CIS_OK) goto cleanup;

    /* 第四阶段：计算公开指纹并构造证书持久化投影。 */
    status = cis_crypto_engine_sm3_digest(crypto,
        (cis_bytes_view_t){csr_info.public_key_der.data, csr_info.public_key_der.len},
        &public_digest, error);
    if (status == CIS_OK)
        status = cis_crypto_engine_sm3_digest(crypto,
            (cis_bytes_view_t){out_certificate_der->data, out_certificate_der->len},
            &certificate_digest, error);
    if (status != CIS_OK) goto cleanup;
    /* 先原子落盘公开 DER，再登记数据库；未知提交时保留文件供恢复核对。 */
    status = store_certificate(certificate_storage_context, request->certificate_id,
        (cis_bytes_view_t){out_certificate_der->data, out_certificate_der->len}, error);
    if (status != CIS_OK) goto cleanup;
    certificate_file_stored = 1;
    certificate_record.certificate_id = request->certificate_id;
    certificate_record.certificate_kind = request->certificate_kind;
    certificate_record.issuer_instance_id = request->issuer_instance_id;
    certificate_record.serial_number = request->serial_number;
    certificate_record.subject_dn_der =
        (cis_bytes_view_t){csr_info.subject_der.data, csr_info.subject_der.len};
    certificate_record.issuer_dn_der = request->issuer_subject_dn_der;
    certificate_record.not_before_unix = request->not_before_unix;
    certificate_record.not_after_unix = request->not_after_unix;
    certificate_record.signature_algorithm = (cis_str_view_t){"SM2_WITH_SM3", 12U};
    certificate_record.public_key_algorithm = (cis_str_view_t){"SM2", 3U};
    certificate_record.subject_key_id = request->subject_key_id;
    certificate_record.signing_key_id = request->issuer_key_id;
    certificate_record.public_key_fingerprint =
        (cis_bytes_view_t){public_key_fingerprint, sizeof(public_key_fingerprint)};
    certificate_record.certificate_fingerprint =
        (cis_bytes_view_t){certificate_fingerprint, sizeof(certificate_fingerprint)};
    certificate_record.certificate_der =
        (cis_bytes_view_t){out_certificate_der->data, out_certificate_der->len};
    certificate_record.lifecycle_state = (cis_str_view_t){"ACTIVE", 6U};

    /* 第五阶段：证书记录、签发实例后处理和成功审计同事务提交。 */
    status = issuance_service_begin(database, 0, &txn, error);
    if (status == CIS_OK)
        status = insert_certificate(txn, &certificate_record, error);
    if (status == CIS_OK)
        status = after_insert(callback_context, txn, request,
                              &certificate_record, error);
    if (status == CIS_OK)
        status = record_audit(callback_context, txn, request,
            (cis_bytes_view_t){certificate_fingerprint,
                               sizeof(certificate_fingerprint)}, error);
    if (status != CIS_OK) {
        issuance_service_rollback(txn);
        txn = NULL;
        goto cleanup;
    }
    status = cis_db_txn_commit(txn, error);
    cis_db_txn_destroy(txn);
    txn = NULL;
    if (status == CIS_OK)
        issuance_service_error(error, CIS_OK, "ok");
    /* 提交结果未知时保留公开 DER 和 certificate_id，供 Repository 幂等核对。 */
cleanup:
    if (txn != NULL) issuance_service_rollback(txn);
    /* 只有确定失败才删除文件；CIS_ERR_OUTCOME_UNKNOWN 必须保留供对账恢复。 */
    if (certificate_file_stored && status != CIS_OK &&
        status != CIS_ERR_OUTCOME_UNKNOWN) {
        cis_error_t cleanup_error = {0};
        (void)remove_certificate(certificate_storage_context, request->certificate_id,
                                 &cleanup_error);
    }
    if (status != CIS_OK && status != CIS_ERR_OUTCOME_UNKNOWN) {
        issuance_service_wipe(out_certificate_der->data, out_certificate_der->capacity);
        out_certificate_der->len = 0U;
    }
    issuance_service_wipe(&issuer_key_record, sizeof(issuer_key_record));
    issuance_service_wipe(&subject_key_record, sizeof(subject_key_record));
    issuance_service_wipe(subject_der, sizeof(subject_der));
    issuance_service_wipe(public_key_der, sizeof(public_key_der));
    issuance_service_wipe(san_der, sizeof(san_der));
    issuance_service_wipe(public_key_fingerprint, sizeof(public_key_fingerprint));
    issuance_service_wipe(certificate_fingerprint, sizeof(certificate_fingerprint));
    return status;
}
