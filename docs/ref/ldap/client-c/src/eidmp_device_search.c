/**
 * @file eidmp_device_search.c
 * @brief EIDMP C 语言客户端受控设备 (ou=Devices) 与设备组 (ou=DeviceGroups) 检索实现
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

/* 受控设备组查询固定属性清单 */
static char *k_device_group_attrs[] = {
    "cn", "description", "member", NULL
};

/* 按过滤器执行单台受控设备检索并反查所属设备组 */
static int search_single_device_by_filter(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    eidmp_device_entry_t **out_device
) {
    struct timeval tv = { (ctx->config.timeout_seconds > 0) ? ctx->config.timeout_seconds : 3, 0 };
    LDAPMessage *result = NULL;
    int rc = ldap_search_ext_s(ctx->ld, base_dn, LDAP_SCOPE_SUBTREE, (char *)filter,
                               eidmp_get_device_attrs(), 0, NULL, NULL, &tv, 1, &result);
    if (rc != LDAP_SUCCESS) {
        if (result) ldap_msgfree(result);
        return eidmp_map_ldap_error(rc);
    }

    LDAPMessage *entry = (ldap_count_entries(ctx->ld, result) > 0)
        ? ldap_first_entry(ctx->ld, result) : NULL;
    if (!entry) {
        ldap_msgfree(result);
        return EIDMP_ERR_NOT_FOUND;
    }

    int parse_rc = eidmp_parse_device_entry(ctx->ld, entry, out_device);
    if (parse_rc == EIDMP_OK && *out_device) {
        char *device_dn = ldap_get_dn(ctx->ld, entry);
        if (device_dn) {
            eidmp_populate_device_groups_reverse(ctx, base_dn, device_dn, *out_device);
            ldap_memfree(device_dn);
        }
    }
    ldap_msgfree(result);
    return parse_rc;
}

/**
 * @brief 按 MAC 地址精准检索受控设备（同时匹配固定MAC eidmpMACAddress 与辅助MAC eidmpAuxiliaryMAC）
 */
int eidmp_search_device_by_mac(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *mac,
    eidmp_device_entry_t **out_device
) {
    if (out_device) *out_device = NULL;
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !mac || !out_device) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char norm_mac[32];
    char escaped_mac[128];
    if (eidmp_normalize_mac(mac, norm_mac, sizeof(norm_mac)) != EIDMP_OK ||
        eidmp_escape_filter_value(norm_mac, escaped_mac, sizeof(escaped_mac)) != 0) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char filter[512];
    int n = snprintf(filter, sizeof(filter),
                     "(&(objectClass=eidmpDevice)(|(eidmpMACAddress=%s)(eidmpAuxiliaryMAC=%s)))",
                     escaped_mac, escaped_mac);
    if (n < 0 || (size_t)n >= sizeof(filter)) return EIDMP_ERR_INVALID_PARAM;

    return search_single_device_by_filter(ctx, base_dn, filter, out_device);
}

/**
 * @brief 按设备 UUID 精准检索受控设备（自动去空白并转大写）
 */
int eidmp_search_device_by_uuid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_uuid,
    eidmp_device_entry_t **out_device
) {
    if (out_device) *out_device = NULL;
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !device_uuid || !out_device) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char norm_uuid[256];
    char escaped_uuid[512];
    if (eidmp_normalize_uuid(device_uuid, norm_uuid, sizeof(norm_uuid)) != EIDMP_OK ||
        eidmp_escape_filter_value(norm_uuid, escaped_uuid, sizeof(escaped_uuid)) != 0) {
        return EIDMP_ERR_INVALID_PARAM;
    }

    char filter[768];
    int n = snprintf(filter, sizeof(filter),
                     "(&(objectClass=eidmpDevice)(eidmpDeviceUUID=%s))", escaped_uuid);
    if (n < 0 || (size_t)n >= sizeof(filter)) return EIDMP_ERR_INVALID_PARAM;

    return search_single_device_by_filter(ctx, base_dn, filter, out_device);
}

/* 通用 RFC 2696 分页单条处理回调：返回 0 继续，1 提前中止，负数表示错误码 */
typedef int (*paged_entry_handler_t)(eidmp_ldap_ctx_t *ctx, LDAPMessage *entry, void *hctx);

/* 通用 RFC 2696 Simple Paged Results 分页循环执行器 */
static int run_paged_search(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    char **attrs,
    int page_size,
    paged_entry_handler_t handler,
    void *hctx
) {
    int actual_page_size = (page_size > 0) ? page_size : 200;
    struct berval curr_cookie = {0, NULL};
    bool has_cookie = false;
    LDAPControl *server_ctrls[2] = {NULL, NULL};
    int total_rc = EIDMP_OK;
    bool more_pages = true;

    while (more_pages) {
        LDAPControl *page_ctrl = NULL;
        int rc = ldap_create_page_control(ctx->ld, actual_page_size,
                                          has_cookie ? &curr_cookie : NULL, 1, &page_ctrl);
        if (curr_cookie.bv_val != NULL) {
            ber_memfree(curr_cookie.bv_val);
            curr_cookie.bv_val = NULL;
            curr_cookie.bv_len = 0;
            has_cookie = false;
        }
        if (rc != LDAP_SUCCESS) {
            total_rc = EIDMP_ERR_SEARCH_FAILED;
            break;
        }

        server_ctrls[0] = page_ctrl;
        LDAPMessage *result = NULL;
        rc = ldap_search_ext_s(ctx->ld, base_dn, LDAP_SCOPE_SUBTREE, (char *)filter,
                               attrs, 0, server_ctrls, NULL, NULL, 0, &result);
        ldap_control_free(page_ctrl);

        if (rc != LDAP_SUCCESS && rc != LDAP_PARTIAL_RESULTS) {
            if (result) ldap_msgfree(result);
            total_rc = eidmp_map_ldap_error(rc);
            break;
        }

        for (LDAPMessage *entry = ldap_first_entry(ctx->ld, result);
             entry != NULL;
             entry = ldap_next_entry(ctx->ld, entry)) {
            int hrc = handler(ctx, entry, hctx);
            if (hrc != 0) {
                if (hrc < 0) total_rc = hrc;
                more_pages = false;
                break;
            }
        }

        if (!more_pages) {
            ldap_msgfree(result);
            break;
        }

        // 解析响应控制块中的下一页 Cookie
        LDAPControl **returned_ctrls = NULL;
        if (ldap_parse_result(ctx->ld, result, NULL, NULL, NULL, NULL, &returned_ctrls, 0) == LDAP_SUCCESS &&
            returned_ctrls != NULL) {
            LDAPControl *resp_ctrl = ldap_control_find(LDAP_CONTROL_PAGEDRESULTS, returned_ctrls, NULL);
            if (resp_ctrl) {
                ber_int_t est_count = 0;
                if (ldap_parse_pageresponse_control(ctx->ld, resp_ctrl, &est_count, &curr_cookie) == LDAP_SUCCESS &&
                    curr_cookie.bv_val != NULL && curr_cookie.bv_len > 0) {
                    has_cookie = true;
                }
            }
            ldap_controls_free(returned_ctrls);
        }
        ldap_msgfree(result);

        if (!has_cookie) more_pages = false;
    }

    if (curr_cookie.bv_val != NULL) {
        ber_memfree(curr_cookie.bv_val);
    }
    return total_rc;
}

typedef struct {
    const char *base_dn;
    eidmp_device_page_callback_t callback;
    void *userdata;
} device_page_ctx_t;

static int handle_device_page_entry(eidmp_ldap_ctx_t *ctx, LDAPMessage *entry, void *hctx) {
    device_page_ctx_t *pctx = (device_page_ctx_t *)hctx;
    eidmp_device_entry_t *device = NULL;
    int parse_rc = eidmp_parse_device_entry(ctx->ld, entry, &device);
    if (parse_rc != EIDMP_OK) return parse_rc;

    char *device_dn = ldap_get_dn(ctx->ld, entry);
    if (device_dn) {
        eidmp_populate_device_groups_reverse(ctx, pctx->base_dn, device_dn, device);
        ldap_memfree(device_dn);
    }
    int cb_rc = pctx->callback(device, pctx->userdata);
    eidmp_ldap_free_device(device);
    return (cb_rc != 0) ? 1 : 0;
}

/**
 * @brief RFC 2696 分页遍历全量受控设备实现
 */
int eidmp_search_devices_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_page_callback_t callback,
    void *userdata
) {
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !callback) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    const char *actual_filter = (filter && filter[0] != '\0')
        ? filter : "(&(objectClass=device)(objectClass=eidmpDevice))";
    device_page_ctx_t pctx = { base_dn, callback, userdata };
    return run_paged_search(ctx, base_dn, actual_filter, eidmp_get_device_attrs(),
                            page_size, handle_device_page_entry, &pctx);
}

typedef struct {
    const char *root_dn;
    eidmp_device_group_page_callback_t callback;
    void *userdata;
} device_group_page_ctx_t;

static int handle_device_group_page_entry(eidmp_ldap_ctx_t *ctx, LDAPMessage *entry, void *hctx) {
    device_group_page_ctx_t *pctx = (device_group_page_ctx_t *)hctx;
    eidmp_device_group_entry_t *group = NULL;
    int parse_rc = eidmp_parse_device_group_entry(ctx->ld, entry, pctx->root_dn, &group);
    if (parse_rc != EIDMP_OK) return parse_rc;

    int cb_rc = pctx->callback(group, pctx->userdata);
    eidmp_ldap_free_device_group(group);
    return (cb_rc != 0) ? 1 : 0;
}

/**
 * @brief RFC 2696 分页遍历全量受控设备组实现（自动过滤空组占位 DN）
 */
int eidmp_search_device_groups_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_group_page_callback_t callback,
    void *userdata
) {
    if (!ctx || !ctx->ld || !ctx->is_bound || !base_dn || !callback) {
        return EIDMP_ERR_INVALID_PARAM;
    }
    const char *actual_filter = (filter && filter[0] != '\0') ? filter : "(objectClass=groupOfNames)";
    device_group_page_ctx_t pctx = { eidmp_extract_root_dn(base_dn), callback, userdata };
    return run_paged_search(ctx, base_dn, actual_filter, k_device_group_attrs,
                            page_size, handle_device_group_page_entry, &pctx);
}
