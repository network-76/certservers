/**
 * @file eidmp_internal.h
 * @brief EIDMP C 语言客户端内部私有头文件
 * @note 单文件行数约束：不超过 700 行
 */

#ifndef EIDMP_INTERNAL_H
#define EIDMP_INTERNAL_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "eidmp_ldap.h"
#include <ldap.h>
#include <stdbool.h>
#include <stddef.h>
#include <strings.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 内部私有会话上下文定义
 */
struct eidmp_ldap_ctx {
    LDAP *ld;                       /**< OpenLDAP 原生会话句柄指针 */
    eidmp_ldap_config_t config;     /**< 客户端配置参数副本 */
    bool is_connected;              /**< 是否已完成底层连接与握手 */
    bool is_bound;                  /**< 是否已成功完成服务账号绑定 */
};

/* --- 内部内存管理与通用辅助函数声明 --- */

/**
 * @brief 安全的字符串复制封装 (类似 strdup，失败返回 NULL)
 */
char* eidmp_strdup(const char *src);

/**
 * @brief 敏感内存数据安全擦除 (防编译器优化清零)
 */
void eidmp_memzero(void *ptr, size_t len);

/**
 * @brief 将原生 OpenLDAP 返回码映射为 EIDMP 统一错误码
 */
int eidmp_map_ldap_error(int ldap_err);

/**
 * @brief 按 RFC 4515 转义 LDAP 过滤器断言值中的特殊字符
 * @return 0 成功；-1 缓冲区不足或参数非法
 */
int eidmp_escape_filter_value(const char *src, char *dst, size_t dst_size);

/**
 * @brief 从 Base DN 中提取根 DN（若以 ou= 开头且含未转义逗号则剥离首级容器）
 */
const char* eidmp_extract_root_dn(const char *base_dn);

/* --- 受控设备归一化、解析与占位 DN 过滤工具声明 (src/eidmp_device_parse.c) --- */

/**
 * @brief 将 MAC 地址归一化为小写冒号格式 (aa:bb:cc:dd:ee:ff)
 */
int eidmp_normalize_mac(const char *raw, char *out, size_t out_size);

/**
 * @brief 将设备 UUID 去除首尾空白并归一化为大写
 */
int eidmp_normalize_uuid(const char *raw, char *out, size_t out_size);

/**
 * @brief 判断成员 DN 是否为 ou=DeviceGroups 空组占位 DN (cn=admin,<root_dn>)
 */
bool eidmp_is_placeholder_member_dn(const char *member_dn, const char *root_dn);

/**
 * @brief 从 DN 首段 RDN 提取 cn= 值并还原 RFC 4514 转义字符
 */
int eidmp_extract_cn_rdn(const char *dn, char *out, size_t out_size);

/**
 * @brief 获取受控设备检索属性清单 (含 eidmpAuxiliaryMAC，以 NULL 结尾)
 */
char** eidmp_get_device_attrs(void);

/**
 * @brief 将单个受控设备 LDAPMessage 条目反序列化为 eidmp_device_entry_t
 */
int eidmp_parse_device_entry(LDAP *ld, LDAPMessage *entry, eidmp_device_entry_t **out_device);

/**
 * @brief 反向查询受控设备所属设备组列表 (ou=DeviceGroups,<root_dn>)
 */
void eidmp_populate_device_groups_reverse(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_dn,
    eidmp_device_entry_t *device
);

/**
 * @brief 将单个设备组条目反序列化为 eidmp_device_group_entry_t（过滤空组占位 DN）
 */
int eidmp_parse_device_group_entry(
    LDAP *ld,
    LDAPMessage *entry,
    const char *root_dn,
    eidmp_device_group_entry_t **out_group
);

/* --- 内部各子模块核心执行接口声明 --- */

/* 连接建立与 TLS 安全协商 (src/eidmp_conn.c) */
int eidmp_conn_connect(eidmp_ldap_ctx_t *ctx);

/* 服务账号绑定鉴权 (src/eidmp_bind.c) */
int eidmp_bind_simple(eidmp_ldap_ctx_t *ctx);

/* 单用户精确匹配检索 (src/eidmp_search.c) */
int eidmp_search_single_user(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *uid,
    eidmp_user_entry_t **out_user
);

/* 按平台用户主键 eidmpUserID 精准检索 (src/eidmp_search.c) */
int eidmp_search_user_by_id(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *user_id,
    eidmp_user_entry_t **out_user
);

/* 分页遍历检索 (src/eidmp_search.c) */
int eidmp_search_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_page_callback_t callback,
    void *userdata
);

/* 按 MAC 精准检索受控设备 (src/eidmp_device_search.c) */
int eidmp_search_device_by_mac(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *mac,
    eidmp_device_entry_t **out_device
);

/* 按 UUID 精准检索受控设备 (src/eidmp_device_search.c) */
int eidmp_search_device_by_uuid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_uuid,
    eidmp_device_entry_t **out_device
);

/* 分页遍历受控设备目录 (src/eidmp_device_search.c) */
int eidmp_search_devices_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_page_callback_t callback,
    void *userdata
);

/* 分页遍历受控设备组目录 (src/eidmp_device_search.c) */
int eidmp_search_device_groups_paged_internal(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_group_page_callback_t callback,
    void *userdata
);

/* 心跳探活 (src/eidmp_heartbeat.c) */
int eidmp_heartbeat_ping(eidmp_ldap_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* EIDMP_INTERNAL_H */
