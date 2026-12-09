/* 中文接口说明：软件模式在线保护材料来源；仅返回短期内存中的密钥，不提供持久化能力。 */
#ifndef CERTSERVERS_MODULES_KEY_PORTS_ONLINE_PROTECTOR_H
#define CERTSERVERS_MODULES_KEY_PORTS_ONLINE_PROTECTOR_H

#include "certservers/common/bytes.h"
#include "certservers/common/error.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_online_protector {
    void *context;
    /* 启动阶段从受控秘密来源取得在线保护密钥；失败必须阻止密钥服务就绪。 */
    cis_status_t (*unlock)(void *context, cis_mut_bytes_t *out_key,
                           cis_error_t *error);
    /* 关闭阶段清除来源适配器持有的敏感状态。 */
    void (*lock)(void *context);
} cis_online_protector_t;

/* 校验并调用在线保护材料解锁端口；密钥必须由调用方安全清理。 */
cis_status_t cis_online_protector_unlock(cis_online_protector_t *protector,
                                         cis_mut_bytes_t *out_key,
                                         cis_error_t *error);
/* 锁定在线保护来源；重复调用必须安全。 */
void cis_online_protector_lock(cis_online_protector_t *protector);

#ifdef __cplusplus
}
#endif
#endif
