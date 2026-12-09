/* 中文接口说明：铜锁软件密码提供者的初始化入口。 */
#ifndef CERTSERVERS_MODULES_CRYPTO_PROVIDERS_TONGSUO_H
#define CERTSERVERS_MODULES_CRYPTO_PROVIDERS_TONGSUO_H
#include "certservers/modules/crypto/ports/crypto_engine.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 初始化铜锁 SM2/SM3 密码提供者；engine 由调用方持有，不分配动态资源。 */
cis_status_t cis_tongsuo_crypto_engine_init(cis_crypto_engine_t *engine, cis_error_t *error);
#ifdef __cplusplus
}
#endif
#endif
