/*
 * 中文接口说明：企业目录人员密码认证服务。
 * 目录密码只用于本次 LDAP Bind，不保存、不哈希；成功后以目录稳定用户 ID 映射本地身份主体。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_APPLICATION_DIRECTORY_AUTHENTICATION_H
#define CERTSERVERS_MODULES_IDENTITY_APPLICATION_DIRECTORY_AUTHENTICATION_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/modules/identity/principal.h"
#include "certservers/common/bytes.h"
#include "certservers/common/string.h"
#include "certservers/platform/config/config.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_directory_auth_service cis_directory_auth_service_t;

typedef struct {
    cis_str_view_t url;                 /* ldaps:// 或 ldap://；后者必须启用 StartTLS */
    cis_str_view_t source_code;         /* 目录来源唯一编码，构成主体身份命名空间 */
    cis_str_view_t bind_dn;             /* 只读服务账号 DN */
    cis_bytes_view_t bind_password;     /* 仅在创建服务时复制到受保护内存 */
    cis_str_view_t tls_trust_bundle_file;      /* 严格验证目录服务器证书的信任链文件 */
    cis_str_view_t user_base_dn;
    cis_str_view_t login_attribute;     /* 例如 uid */
    cis_str_view_t display_name_attribute; /* 例如 cn */
    cis_str_view_t unique_id_attribute; /* 必须指向稳定的 eidmpUserID */
    uint32_t connect_timeout_seconds;
    uint32_t search_timeout_seconds;
    uint8_t use_starttls;
    uint8_t verify_server_certificate;  /* 生产环境必须为 1 */
} cis_directory_auth_config_t;

/* 创建目录认证服务；验证配置并复制服务绑定凭据，禁止关闭证书校验。 */
cis_status_t cis_directory_auth_service_create(
    cis_db_t *db, const cis_directory_auth_config_t *config,
    cis_directory_auth_service_t **out_service, cis_error_t *out_error);

/*
 * 直接从 cis.conf 的 [ldap] 节读取目录参数，并从 bind_password_file 受保护文件读取服务密码。
 * 秘密文件须为 root 或当前服务账号所有的普通文件，且不得允许组/其他用户写入。
 */
cis_status_t cis_directory_auth_service_create_from_config(
    cis_db_t *db, const cis_config_t *config,
    cis_directory_auth_service_t **out_service, cis_error_t *out_error);

/* 销毁目录认证服务并清理服务绑定密码。 */
void cis_directory_auth_service_destroy(cis_directory_auth_service_t *service);

/*
 * 验证员工目录用户名/密码。成功返回服务端创建的不透明主体句柄。
 * 用户主体按“目录来源 + eidmpUserID”幂等创建；不会授予任何管理角色。
 */
cis_status_t cis_directory_authenticate(
    cis_directory_auth_service_t *service, cis_str_view_t login_name,
    cis_bytes_view_t password, cis_auth_principal_t **out_principal,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
