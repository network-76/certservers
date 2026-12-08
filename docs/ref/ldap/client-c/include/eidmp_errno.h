/**
 * @file eidmp_errno.h
 * @brief EIDMP C 语言客户端统一错误码定义
 * @note 单文件行数约束：不超过 700 行
 */

#ifndef EIDMP_ERRNO_H
#define EIDMP_ERRNO_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 客户端函数返回错误码枚举
 */
typedef enum {
    EIDMP_OK                  = 0,   /**< 操作成功完成 */
    EIDMP_ERR_INVALID_PARAM   = -1,  /**< 输入参数非法或关键指针为空 */
    EIDMP_ERR_NOMEM           = -2,  /**< 内存分配失败 (malloc/calloc) */
    EIDMP_ERR_CONNECT_FAILED  = -3,  /**< 建立底层 TCP 连接失败或超时 */
    EIDMP_ERR_TLS_FAILED      = -4,  /**< TLS 握手失败、证书验证未通过或加密协商错误 */
    EIDMP_ERR_BIND_FAILED     = -5,  /**< 服务账号 Bind 鉴权失败或凭据错误 */
    EIDMP_ERR_SEARCH_FAILED   = -6,  /**< 发起或执行 LDAP 检索请求失败 */
    EIDMP_ERR_NOT_FOUND       = -7,  /**< 目标条目不存在 */
    EIDMP_ERR_TIMEOUT         = -8,  /**< 操作超时 */
    EIDMP_ERR_SERVER_DOWN     = -9,  /**< LDAP 服务端不可达或连接已关闭 */
    EIDMP_ERR_INTERNAL        = -99  /**< 内部未知系统错误 */
} eidmp_error_t;

/**
 * @brief 将错误码转换为中文描述文本
 * @param[in] err 错误码
 * @return 错误信息字符串指针 (静态只读)
 */
const char* eidmp_strerror(eidmp_error_t err);

#ifdef __cplusplus
}
#endif

#endif /* EIDMP_ERRNO_H */

