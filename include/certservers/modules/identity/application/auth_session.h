/*
 * 中文接口说明：认证会话应用服务。
 * 客户端只接收 64 位十六进制编码的 256 bit 随机令牌；数据库只保存 SHA-256 摘要。
 * 会话认证成功后返回仅供当前请求使用的不透明主体句柄，调用方不得跨请求复用。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_APPLICATION_AUTH_SESSION_H
#define CERTSERVERS_MODULES_IDENTITY_APPLICATION_AUTH_SESSION_H

#include <stddef.h>
#include <stdint.h>
#include "certservers/modules/identity/principal.h"
#include "certservers/common/string.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_auth_session_service cis_auth_session_service_t;

#define CIS_AUTH_SESSION_VIEW_ROLE_MAX 32U
#define CIS_AUTH_SESSION_VIEW_ROLE_CODE_MAX 64U
#define CIS_AUTH_SESSION_VIEW_ROLE_NAME_MAX 128U
#define CIS_AUTH_SESSION_VIEW_SCOPE_ID_MAX 128U

typedef struct {
    char code[CIS_AUTH_SESSION_VIEW_ROLE_CODE_MAX + 1U];
    char name[CIS_AUTH_SESSION_VIEW_ROLE_NAME_MAX + 1U];
    uint8_t scope_type;
    char scope_object_id[CIS_AUTH_SESSION_VIEW_SCOPE_ID_MAX + 1U];
} cis_auth_session_role_view_t;

typedef struct {
    uint8_t principal_type;
    char display_name[129U];
    uint8_t has_display_name;
    cis_auth_session_role_view_t roles[CIS_AUTH_SESSION_VIEW_ROLE_MAX];
    size_t role_count;
} cis_auth_session_view_t;

typedef enum {
    CIS_AUTH_SESSION_REVOKE_LOGOUT = 1,
    CIS_AUTH_SESSION_REVOKE_ADMIN = 2,
    CIS_AUTH_SESSION_REVOKE_PASSWORD_RESET = 3,
    CIS_AUTH_SESSION_REVOKE_ACCOUNT_DISABLED = 4,
    CIS_AUTH_SESSION_REVOKE_SECURITY = 5
} cis_auth_session_revoke_reason_t;

#define CIS_AUTH_SESSION_TOKEN_HEX_LENGTH 64U
#define CIS_AUTH_SESSION_TOKEN_BUFFER_SIZE 65U

/* 创建会话服务；空闲超时不得大于绝对有效期。 */
cis_status_t cis_auth_session_service_create(
    cis_db_t *db, uint32_t idle_timeout_seconds,
    uint32_t absolute_timeout_seconds,
    cis_auth_session_service_t **out_service, cis_error_t *out_error);

/* 销毁会话服务；不影响数据库中已创建的会话。 */
void cis_auth_session_service_destroy(cis_auth_session_service_t *service);

/*
 * 为已认证主体创建会话。authn_method：1 本地密码，2 企业目录密码。
 * 成功时输出 64 个小写十六进制字符；调用方必须安全保存并仅通过 TLS 传输。
 */
cis_status_t cis_auth_session_create(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal, uint8_t authn_method,
    cis_str_view_t client_metadata,
    char *out_token, size_t token_capacity, size_t *out_token_length,
    cis_error_t *out_error);

/*
 * 验证会话令牌并返回当前请求专用主体句柄；成功时续期空闲有效期。
 * 无效、过期、撤销、主体禁用或授权版本变化统一返回 PERMISSION_DENIED。
 */
cis_status_t cis_auth_session_authenticate(
    cis_auth_session_service_t *service, cis_str_view_t token,
    cis_auth_principal_t **out_principal, cis_error_t *out_error);

/*
 * 读取当前请求主体的安全展示信息。只返回主体类型、显示名和当前有效角色分配；
 * 不暴露主体数据库主键、外部稳定标识或权限内部主键。
 */
cis_status_t cis_auth_session_describe(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal,
    cis_auth_session_view_t *out_view,
    cis_error_t *out_error);

/* 撤销当前令牌对应的会话；令牌明文不会写入数据库或日志。 */
cis_status_t cis_auth_session_revoke(
    cis_auth_session_service_t *service, cis_str_view_t token,
    cis_auth_session_revoke_reason_t reason, cis_error_t *out_error);

/* 撤销指定主体的全部活动会话；用于管理员操作、禁用和密码重置。 */
cis_status_t cis_auth_session_revoke_principal(
    cis_auth_session_service_t *service,
    const cis_auth_principal_t *principal,
    cis_auth_session_revoke_reason_t reason,
    uint64_t *out_revoked_count, cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
