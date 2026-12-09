/* 中文接口说明：3-of-5 离线恢复份额；份额只在恢复流程内存中出现，不写入 CIS 数据库。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_KEY_RECOVERY_H
#define CERTSERVERS_MODULES_KEY_PORTS_KEY_RECOVERY_H
#include "certservers/modules/crypto/ports/crypto_engine.h"
#ifdef __cplusplus
extern "C" {
#endif
#define CIS_KEY_RECOVERY_THRESHOLD 3U
#define CIS_KEY_RECOVERY_SHARE_COUNT 5U
#define CIS_KEY_RECOVERY_SHARE_MAX 64U

typedef struct {
    uint8_t data[CIS_KEY_RECOVERY_SHARE_MAX];
    size_t len;
} cis_key_recovery_share_t;

/* 将 16/32 字节在线保护密钥拆分为 5 份，任意 3 份可恢复；调用方负责离线分发。 */
cis_status_t cis_key_recovery_split(
    cis_crypto_engine_t *engine, cis_bytes_view_t secret,
    cis_key_recovery_share_t shares[CIS_KEY_RECOVERY_SHARE_COUNT],
    cis_error_t *error);

/* 使用 3 份不同索引的离线材料恢复在线保护密钥；失败时清除输出。 */
/* 安全清理一份离线恢复材料；清理后长度归零。 */
void cis_key_recovery_share_clear(cis_key_recovery_share_t *share);
cis_status_t cis_key_recovery_reconstruct(
    const cis_key_recovery_share_t shares[CIS_KEY_RECOVERY_THRESHOLD],
    cis_mut_bytes_t *secret, cis_error_t *error);

#ifdef __cplusplus
}
#endif
#endif
