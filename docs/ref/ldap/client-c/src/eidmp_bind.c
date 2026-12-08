/**
 * @file eidmp_bind.c
 * @brief EIDMP C 语言客户端服务账号 Simple Bind 认证实现
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <string.h>

int eidmp_bind_simple(eidmp_ldap_ctx_t *ctx) {
    if (!ctx || !ctx->ld || !ctx->is_connected) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    if (strlen(ctx->config.bind_dn) == 0) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    // 使用 SASL Simple Bind 发起绑定鉴权
    struct berval cred;
    cred.bv_val = ctx->config.bind_password;
    cred.bv_len = strlen(ctx->config.bind_password);

    int rc = ldap_sasl_bind_s(
        ctx->ld,
        ctx->config.bind_dn,
        LDAP_SASL_SIMPLE,
        &cred,
        NULL,
        NULL,
        NULL
    );

    if (rc != LDAP_SUCCESS) {
        // 失败时保留凭据以便同一会话重试；eidmp_ldap_destroy 会统一擦除配置副本
        return eidmp_map_ldap_error(rc);
    }

    // 绑定成功后立即擦除内存中的密码明文
    eidmp_memzero(ctx->config.bind_password, sizeof(ctx->config.bind_password));

    ctx->is_bound = true;
    return EIDMP_OK;
}

