/* 中文适配器接口：通过 systemd Credentials 目录读取由 systemd 解密后注入的在线保护密钥。 */
#ifndef CERTSERVERS_MODULES_KEY_PROVIDERS_SYSTEMD_CREDENTIAL_H
#define CERTSERVERS_MODULES_KEY_PROVIDERS_SYSTEMD_CREDENTIAL_H
#include "certservers/modules/key/ports/online_protector.h"
#ifdef __cplusplus
extern "C" {
#endif
#define CIS_SYSTEMD_CREDENTIAL_NAME_MAX 64U
typedef struct {
    char credential_name[CIS_SYSTEMD_CREDENTIAL_NAME_MAX];
} cis_systemd_credential_provider_t;
/* 初始化 systemd 凭据来源；credential_name 只能是单个文件名，不能包含路径。 */
cis_status_t cis_systemd_credential_provider_init(
    cis_systemd_credential_provider_t *provider,
    cis_online_protector_t *protector,
    const char *credential_name,
    cis_error_t *error);
#ifdef __cplusplus
}
#endif
#endif
