/* 中文端口接口：身份模块调用 LDAP 出站适配器完成员工目录凭据验证；不暴露 LDAP SDK 类型。 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PORTS_DIRECTORY_AUTHENTICATOR_H
#define CERTSERVERS_MODULES_IDENTITY_PORTS_DIRECTORY_AUTHENTICATOR_H
#include <stddef.h>
#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#include "certservers/common/string.h"
#ifdef __cplusplus
extern "C" {
#endif
#define CIS_DIRECTORY_AUTH_ID_MAX 255U
#define CIS_DIRECTORY_AUTH_DISPLAY_MAX 128U
typedef struct {
    cis_str_view_t url;
    cis_str_view_t bind_dn;
    cis_bytes_view_t bind_password;
    cis_str_view_t tls_trust_bundle_file;
    cis_str_view_t user_base_dn;
    cis_str_view_t login_attribute;
    cis_str_view_t display_name_attribute;
    cis_str_view_t unique_id_attribute;
    uint32_t connect_timeout_seconds;
    uint32_t search_timeout_seconds;
    uint8_t use_starttls;
} cis_directory_authenticator_config_t;
typedef struct {
    char external_id[CIS_DIRECTORY_AUTH_ID_MAX + 1U];
    char display_name[CIS_DIRECTORY_AUTH_DISPLAY_MAX + 1U];
} cis_directory_identity_t;
/* 通过服务账号检索唯一员工、检查目录状态，再以员工 DN Bind 验证密码。 */
cis_status_t cis_ldap_directory_authenticate(
    const cis_directory_authenticator_config_t *config,
    cis_str_view_t login_name, cis_bytes_view_t password,
    cis_directory_identity_t *out_identity, cis_error_t *out_error);
#ifdef __cplusplus
}
#endif
#endif
