/**
 * @file eidmp_client.c
 * @brief EIDMP C 语言客户端顶层会话生命周期与核心接口编排
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stdlib.h>
#include <string.h>

/**
 * @brief 初始化客户端上下文并建立网络连接
 */
int eidmp_ldap_init(eidmp_ldap_ctx_t **ctx, const eidmp_ldap_config_t *config) {
    if (!ctx || !config) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    *ctx = NULL;

    // 参数基础校验
    if (strlen(config->host) == 0 || config->port <= 0 || config->port > 65535) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    eidmp_ldap_ctx_t *new_ctx = (eidmp_ldap_ctx_t *)calloc(1, sizeof(eidmp_ldap_ctx_t));
    if (!new_ctx) {
        return EIDMP_ERR_NOMEM;
    }

    // 保存配置副本
    memcpy(&new_ctx->config, config, sizeof(eidmp_ldap_config_t));
    new_ctx->is_connected = false;
    new_ctx->is_bound = false;

    // 建立网络会话与 TLS 通道
    int rc = eidmp_conn_connect(new_ctx);
    if (rc != EIDMP_OK) {
        eidmp_ldap_destroy(new_ctx);
        return rc;
    }

    *ctx = new_ctx;
    return EIDMP_OK;
}

/**
 * @brief 服务账号认证绑定
 */
int eidmp_ldap_bind(eidmp_ldap_ctx_t *ctx) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_bind_simple(ctx);
}

/**
 * @brief 单用户精准检索（按 uid）
 */
int eidmp_ldap_get_user_by_uid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *uid,
    eidmp_user_entry_t **out_user
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_single_user(ctx, base_dn, uid, out_user);
}

/**
 * @brief 单用户精准检索（按平台主键 eidmpUserID）
 */
int eidmp_ldap_get_user_by_id(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *user_id,
    eidmp_user_entry_t **out_user
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_user_by_id(ctx, base_dn, user_id, out_user);
}

/**
 * @brief 分页检索用户目录
 */
int eidmp_ldap_search_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_page_callback_t callback,
    void *userdata
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_paged_internal(ctx, base_dn, filter, page_size, callback, userdata);
}

/**
 * @brief 心跳探活
 */
int eidmp_ldap_ping(eidmp_ldap_ctx_t *ctx) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_heartbeat_ping(ctx);
}

/**
 * @brief 断开连接并销毁客户端上下文
 */
void eidmp_ldap_destroy(eidmp_ldap_ctx_t *ctx) {
    if (!ctx) {
        return;
    }

    if (ctx->ld) {
        ldap_unbind_ext_s(ctx->ld, NULL, NULL);
        ctx->ld = NULL;
    }

    // 擦除配置中的敏感信息
    eidmp_memzero(&ctx->config, sizeof(eidmp_ldap_config_t));
    ctx->is_connected = false;
    ctx->is_bound = false;

    free(ctx);
}

/**
 * @brief 按 MAC 地址精准检索受控设备
 */
int eidmp_ldap_get_device_by_mac(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *mac,
    eidmp_device_entry_t **out_device
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_device_by_mac(ctx, base_dn, mac, out_device);
}

/**
 * @brief 按设备 UUID 精准检索受控设备
 */
int eidmp_ldap_get_device_by_uuid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_uuid,
    eidmp_device_entry_t **out_device
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_device_by_uuid(ctx, base_dn, device_uuid, out_device);
}

/**
 * @brief 分页检索受控设备目录
 */
int eidmp_ldap_search_devices_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_page_callback_t callback,
    void *userdata
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_devices_paged_internal(ctx, base_dn, filter, page_size, callback, userdata);
}

/**
 * @brief 分页检索受控设备组目录
 */
int eidmp_ldap_search_device_groups_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_group_page_callback_t callback,
    void *userdata
) {
    if (!ctx) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    return eidmp_search_device_groups_paged_internal(ctx, base_dn, filter, page_size, callback, userdata);
}

