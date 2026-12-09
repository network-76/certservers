/* 中文接口说明：生成不可复用的随机 KEY-ID；数据库唯一约束负责最终碰撞防护。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_KEY_IDENTIFIER_H
#define CERTSERVERS_MODULES_KEY_PORTS_KEY_IDENTIFIER_H
#include "certservers/modules/crypto/ports/crypto_engine.h"
#ifdef __cplusplus
extern "C" {
#endif
#define CIS_KEY_ID_TEXT_SIZE 37U
typedef struct { char value[CIS_KEY_ID_TEXT_SIZE]; } cis_key_id_text_t;
/* 使用密码学安全随机数生成 UUIDv4 格式 KEY-ID；输出包含结尾 NUL。 */
cis_status_t cis_key_id_generate(cis_crypto_engine_t *engine,
                                 cis_key_id_text_t *out_id,
                                 cis_error_t *error);
#ifdef __cplusplus
}
#endif
#endif
