/* 中文端口说明：SDF 硬件密码提供者抽象；业务模块只持有不透明设备密钥引用。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_SDF_PROVIDER_H
#define CERTSERVERS_MODULES_KEY_PORTS_SDF_PROVIDER_H
#include "certservers/common/bytes.h"
#include "certservers/common/error.h"
#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    void *context;
    /* 打开设备并完成自检；设备不可用时启动必须失败关闭。 */
    cis_status_t (*open)(void *context, cis_error_t *error);
    /* 在设备内部生成 SM2 密钥，输出不透明引用和公钥，不导出私钥。 */
    cis_status_t (*generate_sm2)(void *context, uint32_t usage,
                                 cis_mut_bytes_t *key_reference,
                                 cis_mut_bytes_t *public_der, cis_error_t *error);
    /* 使用设备内密钥引用执行 SM2/SM3 签名。 */
    cis_status_t (*sign_sm2)(void *context, cis_bytes_view_t key_reference,
                              cis_bytes_view_t message,
                              cis_mut_bytes_t *signature, cis_error_t *error);
    /* 验证 SM2/SM3 签名。 */
    cis_status_t (*verify_sm2)(void *context, cis_bytes_view_t public_der,
                                cis_bytes_view_t message,
                                cis_bytes_view_t signature, cis_error_t *error);
    /* 设备侧销毁密钥；返回成功后仍需执行句柄失效验证。 */
    cis_status_t (*destroy_key)(void *context, cis_bytes_view_t key_reference,
                                cis_error_t *error);
    /* 关闭设备会话并清理句柄。 */
    void (*close)(void *context);
} cis_sdf_provider_t;

/* 硬件提供者不得提供私钥导出函数；业务层不能取得设备私钥材料。 */
#ifdef __cplusplus
}
#endif
#endif
