/**
 * @file eidmp_types.h
 * @brief EIDMP C 语言客户端核心数据结构与枚举定义
 * @note 单文件行数约束：不超过 700 行
 */

#ifndef EIDMP_TYPES_H
#define EIDMP_TYPES_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 传输层加密模式枚举
 */
typedef enum {
    EIDMP_ENC_NONE     = 0,  /**< 纯明文传输 (默认 389 端口) */
    EIDMP_ENC_STARTTLS = 1,  /**< 端口 389 协商 StartTLS 协议升级 */
    EIDMP_ENC_LDAPS    = 2   /**< 端口 636 原生 LDAPS 加密通道 */
} eidmp_enc_mode_t;

/**
 * @brief 客户端初始化配置结构体
 */
typedef struct {
    char host[256];                  /**< LDAP 服务端主机 IP 或域名 */
    int port;                        /**< 端口号 (明文/StartTLS 默认 389; LDAPS 默认 636) */
    eidmp_enc_mode_t enc_mode;       /**< 加密通信模式 */
    char ca_cert_path[512];          /**< CA 根证书本地路径 (PEM 格式；严格校验下必填) */
    bool insecure_skip_verify;       /**< 是否跳过服务端证书有效性校验 (允许自签名证书) */
    char bind_dn[256];               /**< 设备专用服务账号识别名 (Bind DN) */
    char bind_password[128];         /**< 服务账号鉴权密码凭据 */
    int timeout_seconds;             /**< 网络连接及单次操作超时阈值 (秒) */
} eidmp_ldap_config_t;

/**
 * @brief 用户目录核心属性条目结构体 (对应 inetOrgPerson)
 */
typedef struct {
    char *user_id;                   /**< 平台全局唯一主键 (eidmpUserID，对应受控设备 eidmpOwnerUserID，需发布 eidmpUser schema 后有值) */
    char *uid;                       /**< 用户登录账号 (唯一登录名) */
    char *cn;                        /**< 用户姓名/显示全称 */
    char *gender;                    /**< 用户性别 (平台自定义扩展属性，需发布 schema 后才有值) */
    char *mail;                      /**< 电子邮箱地址 */
    char *telephone;                 /**< 联系电话/手机号 */
    char *department_number;         /**< 所属部门编码 */
    char *department_name;           /**< 所属部门名称 (ou) */
    char *employee_type;             /**< 业务状态枚举: PENDING_ACTIVE/NORMAL/DISABLED/RESIGNED */
    char **groups;                   /**< 所属用户组 DN 字符串数组 (以 NULL 结尾) */
    size_t group_count;              /**< 所属用户组总数量 */
    bool is_locked;                  /**< 账号是否已被冻结锁定 */
} eidmp_user_entry_t;

/**
 * @brief 不透明客户端会话上下文句柄
 */
typedef struct eidmp_ldap_ctx eidmp_ldap_ctx_t;

/**
 * @brief 受控设备目录核心属性条目结构体 (对应 device + eidmpDevice)
 */
typedef struct {
    char *device_uuid;               /**< 设备全局唯一标识 (eidmpDeviceUUID，缺失时回退 cn) */
    char *device_name;               /**< 设备名称 (eidmpDeviceName) */
    char *device_type;               /**< 叶子分类编码 (eidmpDeviceType，如 NETWORK.AP) */
    char *category_path;             /**< 分类物化路径 (eidmpDeviceCategoryPath，如 /1/3/) */
    char *device_os;                 /**< 操作系统 (eidmpDeviceOS，枚举码或 OTHER:<文本>) */
    char *manufacturer;              /**< 制造厂商 (eidmpManufacturer) */
    char *product_model;             /**< 产品型号 (eidmpProductModel) */
    char *serial_number;             /**< 硬件序列号 (标准属性 serialNumber) */
    char *mac_address;               /**< 固定MAC (eidmpMACAddress，小写冒号格式) */
    char **auxiliary_macs;           /**< 辅助MAC列表 (eidmpAuxiliaryMAC，伪随机MAC，以 NULL 结尾，最多10条) */
    size_t auxiliary_mac_count;      /**< 辅助MAC数量 */
    char *owner_user_id;             /**< 关联使用人账号 ID (eidmpOwnerUserID，可为空) */
    char *ownership_type;            /**< 所有权类型 (eidmpOwnershipType: COMPANY / PERSONAL) */
    char *dept_id;                   /**< 所属部门 ID 字符串 (eidmpDeptID) */
    char *device_status;             /**< 设备状态 (eidmpDeviceStatus: ACTIVE / DISABLED / SCRAPPED) */
    char **groups;                   /**< 所属设备组显示名数组 (以 NULL 结尾) */
    size_t group_count;              /**< 所属设备组总数量 */
    bool is_active;                  /**< 派生准入判定：仅 device_status 忽略大小写等于 "ACTIVE" 时为 true */
} eidmp_device_entry_t;

/**
 * @brief 受控设备组目录核心属性条目结构体 (对应 ou=DeviceGroups 下 groupOfNames)
 */
typedef struct {
    char *group_code;                /**< 设备组唯一编码 (cn) */
    char *description;               /**< 设备组名称及描述 (description) */
    char **member_uuids;             /**< 有效成员设备 UUID 数组 (以 NULL 结尾，已过滤空组占位 DN) */
    size_t member_count;             /**< 有效成员设备数量 */
} eidmp_device_group_entry_t;

#ifdef __cplusplus
}
#endif

#endif /* EIDMP_TYPES_H */

