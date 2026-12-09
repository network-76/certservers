/* 中文接口说明：软件密钥私钥的在线信封保护接口；私钥仅以密文形式持久化。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_KEY_PROTECTION_H
#define CERTSERVERS_MODULES_KEY_PORTS_KEY_PROTECTION_H

#include "certservers/common/error.h"
#include "certservers/common/string.h"
#include "certservers/modules/crypto/ports/crypto_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_mut_bytes_t ciphertext;
    cis_mut_bytes_t nonce;
    cis_mut_bytes_t tag;
} cis_key_sealed_material_t;

/* 使用在线保护密钥和 SM4-GCM 加密私钥 DER；AAD 绑定 KEY-ID 与算法标识。 */
cis_status_t cis_key_protection_seal_private(
    cis_crypto_engine_t *engine, cis_bytes_view_t online_key,
    cis_str_view_t key_id, cis_str_view_t algorithm,
    cis_bytes_view_t private_der, cis_key_sealed_material_t *sealed,
    cis_error_t *error);

/* 验证 AAD 并解密私钥 DER；认证失败时输出缓冲区必须被清理。 */
cis_status_t cis_key_protection_unseal_private(
    cis_crypto_engine_t *engine, cis_bytes_view_t online_key,
    cis_str_view_t key_id, cis_str_view_t algorithm,
    cis_bytes_view_t ciphertext, cis_bytes_view_t nonce,
    cis_bytes_view_t tag, cis_mut_bytes_t *private_der,
    cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
