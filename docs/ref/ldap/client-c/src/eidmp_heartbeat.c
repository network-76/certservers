/**
 * @file eidmp_heartbeat.c
 * @brief EIDMP C 语言客户端 Root DSE 轻量心跳探测实现
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <sys/time.h>

int eidmp_heartbeat_ping(eidmp_ldap_ctx_t *ctx) {
    if (!ctx || !ctx->ld || !ctx->is_connected) {
        return EIDMP_ERR_CONNECT_FAILED;
    }

    // 属性 "1.1" 是 LDAP 标准定义的特殊 OID，表示不返回任何属性内容
    char *attrs[] = {"1.1", NULL};
    struct timeval tv;
    tv.tv_sec = 2; // 心跳探活严格控制在 2 秒以内
    tv.tv_usec = 0;

    LDAPMessage *result = NULL;
    int rc = ldap_search_ext_s(
        ctx->ld,
        "",                     /* Root DSE 基准 DN 为空字符串 */
        LDAP_SCOPE_BASE,        /* 仅查询根对象自身 */
        "(objectClass=*)",      /* 匹配所有对象类 */
        attrs,
        0,
        NULL,
        NULL,
        &tv,
        1,
        &result
    );

    if (result) {
        ldap_msgfree(result);
    }

    if (rc != LDAP_SUCCESS) {
        ctx->is_connected = false;
        return EIDMP_ERR_SERVER_DOWN;
    }

    return EIDMP_OK;
}

