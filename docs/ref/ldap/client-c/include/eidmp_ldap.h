/**
 * @file eidmp_ldap.h
 * @brief EIDMP C 语言设备端客户端统一公开接口头文件
 * @note 单文件行数约束：不超过 700 行
 */

#ifndef EIDMP_LDAP_H
#define EIDMP_LDAP_H

#include "eidmp_types.h"
#include "eidmp_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 初始化客户端上下文并建立底层网络连接与 TLS 通道
 * @param[out] ctx 返回创建的客户端上下文指针句柄
 * @param[in] config 客户端配置参数指针
 * @return 0 成功 (EIDMP_OK)；负数表示失败错误码
 */
int eidmp_ldap_init(eidmp_ldap_ctx_t **ctx, const eidmp_ldap_config_t *config);

/**
 * @brief 发起服务账号简单绑定认证 (Simple Bind)
 * @param[in] ctx 客户端上下文指针
 * @return 0 成功 (EIDMP_OK)；负数表示失败错误码
 */
int eidmp_ldap_bind(eidmp_ldap_ctx_t *ctx);

/**
 * @brief 根据用户 UID 进行精准准入查询
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准 (如 "ou=Users,dc=eidmp,dc=com")
 * @param[in] uid 用户唯一登录账号
 * @param[out] out_user 返回分配的用户属性条目结构指针 (使用后需调用 eidmp_ldap_free_user 释放)
 * @return 0 成功查到 (EIDMP_OK)；EIDMP_ERR_NOT_FOUND 未找到；负数表示其他错误
 */
int eidmp_ldap_get_user_by_uid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *uid,
    eidmp_user_entry_t **out_user
);

/**
 * @brief 根据平台用户主键 (eidmpUserID) 进行精准检索（便于由受控设备 eidmpOwnerUserID 反查使用人）
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准 (如 "ou=Users,dc=eidmp,dc=com")
 * @param[in] user_id 平台用户主键 UUID（对应用户条目 eidmpUserID 与设备条目 eidmpOwnerUserID）
 * @param[out] out_user 返回分配的用户属性条目结构指针 (使用后需调用 eidmp_ldap_free_user 释放)
 * @return 0 成功查到 (EIDMP_OK)；EIDMP_ERR_NOT_FOUND 未找到；负数表示其他错误
 */
int eidmp_ldap_get_user_by_id(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *user_id,
    eidmp_user_entry_t **out_user
);

/**
 * @brief 分页遍历单条条目回调函数原型
 * @param[in] user 当前解析出的用户条目指针 (只读)
 * @param[in,out] userdata 用户传入的自定义上下文数据
 * @return 0 继续下一条；非 0 提前中止遍历
 */
typedef int (*eidmp_page_callback_t)(const eidmp_user_entry_t *user, void *userdata);

/**
 * @brief 分页检索用户列表 (RFC 2696 Simple Paged Results)
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准节点
 * @param[in] filter 搜索过滤表达式 (可为空，默认 "(objectClass=inetOrgPerson)")
 * @param[in] page_size 单页条目上限 (推荐 100~500)
 * @param[in] callback 每处理一条用户数据时的回调函数
 * @param[in,out] userdata 传递给回调函数的自定义参数指针
 * @return 0 成功完成全量遍历；负数表示错误码
 */
int eidmp_ldap_search_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_page_callback_t callback,
    void *userdata
);

/**
 * @brief 发起轻量心跳探测 (Root DSE Ping) 以检测连接保活状态
 * @param[in] ctx 客户端上下文指针
 * @return 0 连接健康可用；负数表示链路已中断或异常
 */
int eidmp_ldap_ping(eidmp_ldap_ctx_t *ctx);

/**
 * @brief 释放用户条目结构体及其内部属性字符串占用的堆内存
 * @param[in,out] user 用户条目指针
 */
void eidmp_ldap_free_user(eidmp_user_entry_t *user);

/**
 * @brief 发送 Unbind 请求断开会话并销毁客户端上下文句柄
 * @param[in] ctx 客户端上下文指针；调用方需自行把该指针置空
 */
void eidmp_ldap_destroy(eidmp_ldap_ctx_t *ctx);

/* --- 以下为受控设备与设备组扩展接口 (V1.1 新增，保持既有 7 个基础接口完全兼容) --- */

/**
 * @brief 按 MAC 地址精准检索受控设备（同时匹配固定MAC与辅助MAC）
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准 (如 "ou=Devices,dc=eidmp,dc=com")
 * @param[in] mac 设备 MAC 地址 (支持冒号/连字符/点分/纯十六进制，内部自动归一化为小写冒号格式)
 * @param[out] out_device 返回分配的设备条目指针 (使用后需调用 eidmp_ldap_free_device 释放)
 * @return 0 成功查到 (EIDMP_OK)；EIDMP_ERR_NOT_FOUND 未找到；负数表示其他错误
 */
int eidmp_ldap_get_device_by_mac(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *mac,
    eidmp_device_entry_t **out_device
);

/**
 * @brief 按设备 UUID 精准检索受控设备
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准 (如 "ou=Devices,dc=eidmp,dc=com")
 * @param[in] device_uuid 设备全局唯一标识 (内部自动去除首尾空白并转大写)
 * @param[out] out_device 返回分配的设备条目指针 (使用后需调用 eidmp_ldap_free_device 释放)
 * @return 0 成功查到 (EIDMP_OK)；EIDMP_ERR_NOT_FOUND 未找到；负数表示其他错误
 */
int eidmp_ldap_get_device_by_uuid(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *device_uuid,
    eidmp_device_entry_t **out_device
);

/**
 * @brief 受控设备分页遍历单条条目回调函数原型
 * @param[in] device 当前解析出的受控设备条目指针 (只读)
 * @param[in,out] userdata 用户传入的自定义上下文数据
 * @return 0 继续下一条；非 0 提前中止遍历
 */
typedef int (*eidmp_device_page_callback_t)(const eidmp_device_entry_t *device, void *userdata);

/**
 * @brief 分页检索受控设备列表 (RFC 2696 Simple Paged Results)
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准节点 (如 "ou=Devices,dc=eidmp,dc=com")
 * @param[in] filter 搜索过滤表达式 (可为空，默认 "(&(objectClass=device)(objectClass=eidmpDevice))")
 * @param[in] page_size 单页条目上限 (<= 0 时默认 200)
 * @param[in] callback 每处理一条受控设备数据时的回调函数
 * @param[in,out] userdata 传递给回调函数的自定义参数指针
 * @return 0 成功完成全量遍历；负数表示错误码
 */
int eidmp_ldap_search_devices_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_page_callback_t callback,
    void *userdata
);

/**
 * @brief 受控设备组分页遍历单条条目回调函数原型
 * @param[in] group 当前解析出的受控设备组条目指针 (只读，已过滤空组占位 DN)
 * @param[in,out] userdata 用户传入的自定义上下文数据
 * @return 0 继续下一条；非 0 提前中止遍历
 */
typedef int (*eidmp_device_group_page_callback_t)(const eidmp_device_group_entry_t *group, void *userdata);

/**
 * @brief 分页检索受控设备组列表 (RFC 2696 Simple Paged Results)
 * @param[in] ctx 客户端上下文指针
 * @param[in] base_dn 搜索基准节点 (如 "ou=DeviceGroups,dc=eidmp,dc=com")
 * @param[in] filter 搜索过滤表达式 (可为空，默认 "(objectClass=groupOfNames)")
 * @param[in] page_size 单页条目上限 (<= 0 时默认 200)
 * @param[in] callback 每处理一条设备组数据时的回调函数
 * @param[in,out] userdata 传递给回调函数的自定义参数指针
 * @return 0 成功完成全量遍历；负数表示错误码
 */
int eidmp_ldap_search_device_groups_paged(
    eidmp_ldap_ctx_t *ctx,
    const char *base_dn,
    const char *filter,
    int page_size,
    eidmp_device_group_page_callback_t callback,
    void *userdata
);

/**
 * @brief 释放受控设备条目结构体及其内部属性字符串占用的堆内存
 * @param[in,out] device 受控设备条目指针
 */
void eidmp_ldap_free_device(eidmp_device_entry_t *device);

/**
 * @brief 释放受控设备组条目结构体及其内部成员数组占用的堆内存
 * @param[in,out] group 受控设备组条目指针
 */
void eidmp_ldap_free_device_group(eidmp_device_group_entry_t *group);

#ifdef __cplusplus
}
#endif

#endif /* EIDMP_LDAP_H */

