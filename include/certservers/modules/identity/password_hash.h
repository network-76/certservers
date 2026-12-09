/* 中文接口说明：身份模块的密码凭据记录编码与验证接口；不暴露底层密码派生 SDK。 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASH_H
#define CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASH_H
#include <stddef.h>
#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/common/string.h"
#include "certservers/modules/identity/password_hash_config.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 创建自描述密码哈希记录；输出格式包含算法参数、随机盐和派生摘要。 */
cis_status_t cis_password_hash_record_create(const cis_password_hash_config_t *, cis_bytes_view_t, char *, size_t, size_t *, cis_error_t *);
/* 按记录保存的算法参数验证密码，并报告是否需要按当前策略重新派生。 */
cis_status_t cis_password_hash_record_verify(cis_str_view_t, cis_bytes_view_t, const cis_password_hash_config_t *, uint8_t *, uint8_t *, cis_error_t *);
#ifdef __cplusplus
}
#endif
#endif
