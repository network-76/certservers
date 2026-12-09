/* 中文端口接口：身份模块依赖的密码派生能力；具体实现由出站适配器提供。 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASHER_PORT_H
#define CERTSERVERS_MODULES_IDENTITY_PASSWORD_HASHER_PORT_H
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/modules/identity/password_hash_config.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 生成符合密码策略长度要求的密码学安全随机盐。 */
cis_status_t cis_password_hash_generate_salt(const cis_password_hash_config_t *, cis_mut_bytes_t *, cis_error_t *);
/* 根据策略派生密码摘要；输入视图只读，输出缓冲区由调用方提供。 */
cis_status_t cis_password_hash_derive(const cis_password_hash_config_t *, cis_bytes_view_t, cis_bytes_view_t, cis_mut_bytes_t *, cis_error_t *);
/* 常量时间比较等长摘要；长度不一致时返回不匹配。 */
int cis_password_hash_equal(cis_bytes_view_t, cis_bytes_view_t);
#ifdef __cplusplus
}
#endif
#endif
