/**
 * @file eidmp_conn.c
 * @brief EIDMP C 语言客户端网络连接建立与 TLS 安全协商
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

int eidmp_conn_connect(eidmp_ldap_ctx_t *ctx) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char uri[512];
    const char *scheme = (ctx->config.enc_mode == EIDMP_ENC_LDAPS) ? "ldaps" : "ldap";
    snprintf(uri, sizeof(uri), "%s://%s:%d", scheme, ctx->config.host, ctx->config.port);

    // 1. 初始化 OpenLDAP 句柄
    int rc = ldap_initialize(&ctx->ld, uri);
    if (rc != LDAP_SUCCESS || !ctx->ld) {
        return EIDMP_ERR_CONNECT_FAILED;
    }

    // 2. 强制使用 LDAPv3 协议
    int version = LDAP_VERSION3;
    ldap_set_option(ctx->ld, LDAP_OPT_PROTOCOL_VERSION, &version);

    // 3. 设置网络与响应超时时间
    int timeout_sec = (ctx->config.timeout_seconds > 0) ? ctx->config.timeout_seconds : 5;
    struct timeval tv;
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    ldap_set_option(ctx->ld, LDAP_OPT_NETWORK_TIMEOUT, &tv);
    ldap_set_option(ctx->ld, LDAP_OPT_TIMEOUT, &tv);

    // 4. 配置 TLS 加密环境 (StartTLS 或 LDAPS)
    if (ctx->config.enc_mode != EIDMP_ENC_NONE) {
        // 平台使用自签 CA，严格校验必须显式导入 CA 根证书；-k 仅用于测试工具
        if (!ctx->config.insecure_skip_verify && strlen(ctx->config.ca_cert_path) == 0) {
            ldap_unbind_ext_s(ctx->ld, NULL, NULL);
            ctx->ld = NULL;
            return EIDMP_ERR_TLS_FAILED;
        }

        int reqcert = ctx->config.insecure_skip_verify ? LDAP_OPT_X_TLS_NEVER : LDAP_OPT_X_TLS_DEMAND;
        int tls_rc = ldap_set_option(ctx->ld, LDAP_OPT_X_TLS_REQUIRE_CERT, &reqcert);

        if (tls_rc == LDAP_OPT_SUCCESS && strlen(ctx->config.ca_cert_path) > 0) {
            tls_rc = ldap_set_option(ctx->ld, LDAP_OPT_X_TLS_CACERTFILE, ctx->config.ca_cert_path);
        }
        if (tls_rc == LDAP_OPT_SUCCESS) {
            // 重新初始化句柄级 TLS 上下文，使上述选项在本会话握手中生效
            int new_ctx = 0;
            tls_rc = ldap_set_option(ctx->ld, LDAP_OPT_X_TLS_NEWCTX, &new_ctx);
        }
        if (tls_rc == LDAP_OPT_SUCCESS && ctx->config.enc_mode == EIDMP_ENC_STARTTLS) {
            tls_rc = ldap_start_tls_s(ctx->ld, NULL, NULL);
        }
        if (tls_rc != LDAP_OPT_SUCCESS) {
            ldap_unbind_ext_s(ctx->ld, NULL, NULL);
            ctx->ld = NULL;
            return EIDMP_ERR_TLS_FAILED;
        }
    }

    ctx->is_connected = true;
    return EIDMP_OK;
}

