/**
 * @file eidmp_device_parse.c
 * @brief EIDMP C 语言客户端受控设备归一化、属性解析与设备组反查实现
 * @note 单文件行数约束：不超过 700 行
 */

#include "eidmp_internal.h"
#include <ctype.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>

/* 受控设备查询固定属性清单 (15 个属性，含多值 eidmpAuxiliaryMAC) */
static char *k_device_attrs[] = {
    "cn", "serialNumber",
    "eidmpDeviceUUID", "eidmpDeviceName", "eidmpDeviceType",
    "eidmpDeviceCategoryPath", "eidmpDeviceOS", "eidmpManufacturer",
    "eidmpProductModel", "eidmpMACAddress", "eidmpAuxiliaryMAC",
    "eidmpOwnerUserID", "eidmpOwnershipType", "eidmpDeptID",
    "eidmpDeviceStatus",
    NULL
};

/* 受控设备单值属性到结构体字符串字段偏移的映射表 */
typedef struct {
    const char *attr;
    size_t offset;
} device_attr_map_t;

static const device_attr_map_t k_device_attr_map[] = {
    {"eidmpDeviceUUID",         offsetof(eidmp_device_entry_t, device_uuid)},
    {"eidmpDeviceName",         offsetof(eidmp_device_entry_t, device_name)},
    {"eidmpDeviceType",         offsetof(eidmp_device_entry_t, device_type)},
    {"eidmpDeviceCategoryPath", offsetof(eidmp_device_entry_t, category_path)},
    {"eidmpDeviceOS",           offsetof(eidmp_device_entry_t, device_os)},
    {"eidmpManufacturer",       offsetof(eidmp_device_entry_t, manufacturer)},
    {"eidmpProductModel",       offsetof(eidmp_device_entry_t, product_model)},
    {"serialNumber",            offsetof(eidmp_device_entry_t, serial_number)},
    {"eidmpMACAddress",         offsetof(eidmp_device_entry_t, mac_address)},
    {"eidmpOwnerUserID",        offsetof(eidmp_device_entry_t, owner_user_id)},
    {"eidmpOwnershipType",      offsetof(eidmp_device_entry_t, ownership_type)},
    {"eidmpDeptID",             offsetof(eidmp_device_entry_t, dept_id)},
    {"eidmpDeviceStatus",       offsetof(eidmp_device_entry_t, device_status)},
};

char** eidmp_get_device_attrs(void) {
    return k_device_attrs;
}

/* 十六进制字符转数值 (0~15) */
static int hex_char_to_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* 去除首尾空白，返回起止指针 */
static void trim_whitespace(const char *src, const char **out_start, const char **out_end) {
    const char *s = src;
    while (*s != '\0' && isspace((unsigned char)*s)) s++;
    const char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)*(e - 1))) e--;
    *out_start = s;
    *out_end = e;
}

/* 紧凑归一化 DN 文本（去首尾与未转义逗号两侧空白并转小写），用于占位 DN 精确比对 */
static int normalize_dn_compact(const char *src, char *dst, size_t dst_size) {
    if (!src || !dst || dst_size < 2) return -1;

    const char *start = NULL;
    const char *end = NULL;
    trim_whitespace(src, &start, &end);

    size_t used = 0;
    for (const char *p = start; p < end; ) {
        if (*p == '\\' && (p + 1) < end) {
            if (used + 2 >= dst_size) return -1;
            dst[used++] = '\\';
            dst[used++] = (char)tolower((unsigned char)p[1]);
            p += 2;
        } else if (*p == ',') {
            while (used > 0 && isspace((unsigned char)dst[used - 1])) {
                if (used >= 2 && dst[used - 2] == '\\') break;
                used--;
            }
            if (used + 1 >= dst_size) return -1;
            dst[used++] = ',';
            p++;
            while (p < end && isspace((unsigned char)*p)) p++;
        } else {
            if (used + 1 >= dst_size) return -1;
            dst[used++] = (char)tolower((unsigned char)*p++);
        }
    }
    dst[used] = '\0';
    return 0;
}

/* 安全为结构体字符串字段深拷贝赋值 */
static int assign_attr_dup(char **field, const char *val) {
    if (!field || !val) return EIDMP_ERR_INVALID_PARAM;
    free(*field);
    *field = eidmp_strdup(val);
    return (*field != NULL) ? EIDMP_OK : EIDMP_ERR_NOMEM;
}

/* 释放并重置已分配的辅助 MAC 数组 */
static void free_aux_macs_array(eidmp_device_entry_t *device) {
    if (!device || !device->auxiliary_macs) return;
    for (size_t i = 0; i < device->auxiliary_mac_count; i++) {
        free(device->auxiliary_macs[i]);
    }
    free(device->auxiliary_macs);
    device->auxiliary_macs = NULL;
    device->auxiliary_mac_count = 0;
}

/* 解析多值属性 eidmpAuxiliaryMAC */
static int parse_aux_mac_values(struct berval **vals, eidmp_device_entry_t *device) {
    if (!vals || !device) return EIDMP_OK;

    size_t valid_count = 0;
    for (size_t i = 0; vals[i] != NULL; i++) {
        if (vals[i]->bv_val && vals[i]->bv_len > 0) {
            valid_count++;
        }
    }
    if (valid_count == 0) return EIDMP_OK;

    free_aux_macs_array(device);
    device->auxiliary_macs = (char **)calloc(valid_count + 1, sizeof(char *));
    if (!device->auxiliary_macs) return EIDMP_ERR_NOMEM;

    size_t idx = 0;
    for (size_t i = 0; vals[i] != NULL && idx < valid_count; i++) {
        if (!vals[i]->bv_val || vals[i]->bv_len == 0) continue;
        device->auxiliary_macs[idx] = eidmp_strdup(vals[i]->bv_val);
        if (!device->auxiliary_macs[idx]) {
            device->auxiliary_mac_count = idx;
            return EIDMP_ERR_NOMEM;
        }
        idx++;
    }
    device->auxiliary_mac_count = idx;
    return EIDMP_OK;
}

/**
 * @brief 将 MAC 地址归一化为小写冒号格式 (aa:bb:cc:dd:ee:ff)
 *        支持：纯12位十六进制、冒号分隔(aa:bb:...)、连字符分隔(aa-bb-...)、点分分隔(aabb.ccdd.eeff)
 */
int eidmp_normalize_mac(const char *raw, char *out, size_t out_size) {
    if (!raw || !out || out_size < 18) return EIDMP_ERR_INVALID_PARAM;

    const char *start = NULL;
    const char *end = NULL;
    trim_whitespace(raw, &start, &end);

    size_t len = (size_t)(end - start);
    char hex_digits[12];

    if (len == 12) {
        for (size_t i = 0; i < 12; i++) {
            if (!isxdigit((unsigned char)start[i])) return EIDMP_ERR_INVALID_PARAM;
            hex_digits[i] = (char)tolower((unsigned char)start[i]);
        }
    } else if (len == 14) {
        if (start[4] != '.' || start[9] != '.') return EIDMP_ERR_INVALID_PARAM;
        size_t h = 0;
        for (size_t i = 0; i < 14; i++) {
            if (i == 4 || i == 9) continue;
            if (!isxdigit((unsigned char)start[i])) return EIDMP_ERR_INVALID_PARAM;
            hex_digits[h++] = (char)tolower((unsigned char)start[i]);
        }
    } else if (len == 17) {
        char sep = start[2];
        if (sep != ':' && sep != '-') return EIDMP_ERR_INVALID_PARAM;
        for (size_t g = 0; g < 6; g++) {
            char h1 = start[g * 3];
            char h2 = start[g * 3 + 1];
            if (!isxdigit((unsigned char)h1) || !isxdigit((unsigned char)h2)) return EIDMP_ERR_INVALID_PARAM;
            if (g < 5 && start[g * 3 + 2] != sep) return EIDMP_ERR_INVALID_PARAM;
            hex_digits[g * 2] = (char)tolower((unsigned char)h1);
            hex_digits[g * 2 + 1] = (char)tolower((unsigned char)h2);
        }
    } else {
        return EIDMP_ERR_INVALID_PARAM;
    }

    size_t pos = 0;
    for (size_t g = 0; g < 6; g++) {
        if (g > 0) out[pos++] = ':';
        out[pos++] = hex_digits[g * 2];
        out[pos++] = hex_digits[g * 2 + 1];
    }
    out[pos] = '\0';
    return EIDMP_OK;
}

/**
 * @brief 将设备 UUID 去除首尾空白并归一化为大写
 */
int eidmp_normalize_uuid(const char *raw, char *out, size_t out_size) {
    if (!raw || !out || out_size < 2) return EIDMP_ERR_INVALID_PARAM;

    const char *start = NULL;
    const char *end = NULL;
    trim_whitespace(raw, &start, &end);

    size_t len = (size_t)(end - start);
    if (len == 0 || len >= out_size) return EIDMP_ERR_INVALID_PARAM;

    for (size_t i = 0; i < len; i++) {
        out[i] = (char)toupper((unsigned char)start[i]);
    }
    out[len] = '\0';
    return EIDMP_OK;
}

/**
 * @brief 判断成员 DN 是否为空组占位 DN (cn=admin,<root_dn>)
 */
bool eidmp_is_placeholder_member_dn(const char *member_dn, const char *root_dn) {
    if (!member_dn || member_dn[0] == '\0') return false;

    char compact_member[512];
    if (normalize_dn_compact(member_dn, compact_member, sizeof(compact_member)) != 0) return false;

    // 优先按 root_dn 精确比对 cn=admin,<root_dn>
    if (root_dn && root_dn[0] != '\0') {
        char compact_root[384];
        if (normalize_dn_compact(root_dn, compact_root, sizeof(compact_root)) == 0 && compact_root[0] != '\0') {
            char expected[512];
            int n = snprintf(expected, sizeof(expected), "cn=admin,%s", compact_root);
            if (n > 0 && (size_t)n < sizeof(expected) && strcmp(compact_member, expected) == 0) {
                return true;
            }
        }
    }

    // 兜底识别：cn=admin, 后紧随 dc= 且不包含 ou=devices
    return (strncmp(compact_member, "cn=admin,dc=", 12) == 0 &&
            strstr(compact_member, "ou=devices") == NULL);
}

/**
 * @brief 从 DN 首段 RDN 提取 cn= 值并还原 RFC 4514 转义字符
 */
int eidmp_extract_cn_rdn(const char *dn, char *out, size_t out_size) {
    if (!dn || !out || out_size < 2) return EIDMP_ERR_INVALID_PARAM;

    const char *p = dn;
    while (*p != '\0' && isspace((unsigned char)*p)) p++;
    if (strncasecmp(p, "cn=", 3) != 0) return EIDMP_ERR_INVALID_PARAM;
    p += 3;

    size_t used = 0;
    size_t trimmed_end = 0;
    while (*p != '\0' && *p != ',') {
        if (*p == '\\') {
            if (p[1] == '\0') return EIDMP_ERR_INVALID_PARAM;
            char ch;
            if (isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
                ch = (char)((hex_char_to_val(p[1]) << 4) | hex_char_to_val(p[2]));
                p += 3;
            } else {
                ch = p[1];
                p += 2;
            }
            if (used + 1 >= out_size) return EIDMP_ERR_INVALID_PARAM;
            out[used++] = ch;
            trimmed_end = used;
        } else {
            if (used + 1 >= out_size) return EIDMP_ERR_INVALID_PARAM;
            out[used++] = *p;
            if (!isspace((unsigned char)*p)) trimmed_end = used;
            p++;
        }
    }

    if (trimmed_end == 0) return EIDMP_ERR_INVALID_PARAM;
    out[trimmed_end] = '\0';
    return EIDMP_OK;
}

/* 将单个受控设备 LDAPMessage 条目反序列化为 eidmp_device_entry_t */
int eidmp_parse_device_entry(LDAP *ld, LDAPMessage *entry, eidmp_device_entry_t **out_device) {
    if (!ld || !entry || !out_device) return EIDMP_ERR_INVALID_PARAM;

    eidmp_device_entry_t *device = (eidmp_device_entry_t *)calloc(1, sizeof(eidmp_device_entry_t));
    if (!device) return EIDMP_ERR_NOMEM;

    char *cn_fallback = NULL;
    int rc = EIDMP_OK;
    BerElement *ber = NULL;
    char *attr = ldap_first_attribute(ld, entry, &ber);

    while (attr != NULL) {
        struct berval **vals = ldap_get_values_len(ld, entry, attr);
        if (vals) {
            if (strcasecmp(attr, "eidmpAuxiliaryMAC") == 0) {
                rc = parse_aux_mac_values(vals, device);
            } else if (vals[0] && vals[0]->bv_val) {
                if (strcasecmp(attr, "cn") == 0) {
                    rc = assign_attr_dup(&cn_fallback, vals[0]->bv_val);
                } else {
                    for (size_t i = 0; i < sizeof(k_device_attr_map) / sizeof(k_device_attr_map[0]); i++) {
                        if (strcasecmp(attr, k_device_attr_map[i].attr) == 0) {
                            char **slot = (char **)((char *)device + k_device_attr_map[i].offset);
                            rc = assign_attr_dup(slot, vals[0]->bv_val);
                            break;
                        }
                    }
                }
            }
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
        if (rc != EIDMP_OK) break;
        attr = ldap_next_attribute(ld, entry, ber);
    }

    if (ber) ber_free(ber, 0);
    if (rc != EIDMP_OK) {
        free(cn_fallback);
        eidmp_ldap_free_device(device);
        return rc;
    }

    // 若 eidmpDeviceUUID 缺失则回退使用 cn
    if (!device->device_uuid && cn_fallback) {
        device->device_uuid = cn_fallback;
        cn_fallback = NULL;
    }
    free(cn_fallback);

    device->is_active = (device->device_status != NULL &&
                         strcasecmp(device->device_status, "ACTIVE") == 0);
    *out_device = device;
    return EIDMP_OK;
}

/* 反向查询受控设备所属设备组列表 (ou=DeviceGroups,<root_dn>) */
void eidmp_populate_device_groups_reverse(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_dn,
    eidmp_device_entry_t *device
) {
    if (!ctx || !ctx->ld || !base_dn || !device_dn || !device) return;

    const char *root_dn = eidmp_extract_root_dn(base_dn);
    if (!root_dn || root_dn[0] == '\0') return;

    char groups_base_dn[512];
    int bn = snprintf(groups_base_dn, sizeof(groups_base_dn), "ou=DeviceGroups,%s", root_dn);
    if (bn < 0 || (size_t)bn >= sizeof(groups_base_dn)) return;

    char escaped_dn[512];
    if (eidmp_escape_filter_value(device_dn, escaped_dn, sizeof(escaped_dn)) != 0) return;

    char group_filter[1024];
    int fn = snprintf(group_filter, sizeof(group_filter),
                      "(&(objectClass=groupOfNames)(member=%s))", escaped_dn);
    if (fn < 0 || (size_t)fn >= sizeof(group_filter)) return;

    char *group_attrs[] = {"cn", "description", NULL};
    struct timeval tv = {2, 0};
    LDAPMessage *result = NULL;

    int rc = ldap_search_ext_s(ctx->ld, groups_base_dn, LDAP_SCOPE_SUBTREE, group_filter,
                               group_attrs, 0, NULL, NULL, &tv, 50, &result);
    if (rc != LDAP_SUCCESS || !result) {
        if (result) ldap_msgfree(result);
        return;
    }

    int count = ldap_count_entries(ctx->ld, result);
    if (count > 0) {
        device->groups = (char **)calloc((size_t)count + 1, sizeof(char *));
        if (device->groups) {
            size_t idx = 0;
            for (LDAPMessage *g = ldap_first_entry(ctx->ld, result);
                 g != NULL && idx < (size_t)count;
                 g = ldap_next_entry(ctx->ld, g)) {
                char *g_dn = ldap_get_dn(ctx->ld, g);
                if (!g_dn) continue;
                struct berval **cn_vals = ldap_get_values_len(ctx->ld, g, "cn");
                struct berval **desc_vals = ldap_get_values_len(ctx->ld, g, "description");
                char formatted[512];
                if (cn_vals && cn_vals[0] && desc_vals && desc_vals[0] && desc_vals[0]->bv_len > 0) {
                    snprintf(formatted, sizeof(formatted), "%s (%s)", cn_vals[0]->bv_val, desc_vals[0]->bv_val);
                } else if (cn_vals && cn_vals[0]) {
                    snprintf(formatted, sizeof(formatted), "%s", cn_vals[0]->bv_val);
                } else {
                    snprintf(formatted, sizeof(formatted), "%s", g_dn);
                }
                char *dup = eidmp_strdup(formatted);
                if (dup) device->groups[idx++] = dup;
                if (desc_vals) ldap_value_free_len(desc_vals);
                if (cn_vals) ldap_value_free_len(cn_vals);
                ldap_memfree(g_dn);
            }
            device->group_count = idx;
        }
    }
    ldap_msgfree(result);
}

/* 将单个设备组条目反序列化为 eidmp_device_group_entry_t（过滤空组占位 DN） */
int eidmp_parse_device_group_entry(
    LDAP *ld,
    LDAPMessage *entry,
    const char *root_dn,
    eidmp_device_group_entry_t **out_group
) {
    if (!ld || !entry || !out_group) return EIDMP_ERR_INVALID_PARAM;

    eidmp_device_group_entry_t *group =
        (eidmp_device_group_entry_t *)calloc(1, sizeof(eidmp_device_group_entry_t));
    if (!group) return EIDMP_ERR_NOMEM;

    int rc = EIDMP_OK;
    BerElement *ber = NULL;
    char *attr = ldap_first_attribute(ld, entry, &ber);

    while (attr != NULL) {
        struct berval **vals = ldap_get_values_len(ld, entry, attr);
        if (vals) {
            if (strcasecmp(attr, "cn") == 0 && vals[0] && vals[0]->bv_val) {
                rc = assign_attr_dup(&group->group_code, vals[0]->bv_val);
            } else if (strcasecmp(attr, "description") == 0 && vals[0] && vals[0]->bv_val) {
                rc = assign_attr_dup(&group->description, vals[0]->bv_val);
            } else if (strcasecmp(attr, "member") == 0) {
                size_t valid_count = 0;
                for (size_t i = 0; vals[i] != NULL; i++) {
                    if (vals[i]->bv_val && !eidmp_is_placeholder_member_dn(vals[i]->bv_val, root_dn)) {
                        valid_count++;
                    }
                }
                if (valid_count > 0) {
                    group->member_uuids = (char **)calloc(valid_count + 1, sizeof(char *));
                    if (!group->member_uuids) {
                        rc = EIDMP_ERR_NOMEM;
                    } else {
                        size_t idx = 0;
                        for (size_t i = 0; vals[i] != NULL && idx < valid_count; i++) {
                            const char *member_dn = vals[i]->bv_val;
                            if (!member_dn || eidmp_is_placeholder_member_dn(member_dn, root_dn)) continue;
                            char uuid_buf[256];
                            const char *item = (eidmp_extract_cn_rdn(member_dn, uuid_buf, sizeof(uuid_buf)) == EIDMP_OK)
                                ? uuid_buf : member_dn;
                            group->member_uuids[idx] = eidmp_strdup(item);
                            if (!group->member_uuids[idx]) {
                                rc = EIDMP_ERR_NOMEM;
                                break;
                            }
                            idx++;
                        }
                        group->member_count = idx;
                    }
                }
            }
            ldap_value_free_len(vals);
        }
        ldap_memfree(attr);
        if (rc != EIDMP_OK) break;
        attr = ldap_next_attribute(ld, entry, ber);
    }

    if (ber) ber_free(ber, 0);
    if (rc != EIDMP_OK) {
        eidmp_ldap_free_device_group(group);
        return rc;
    }
    *out_group = group;
    return EIDMP_OK;
}

