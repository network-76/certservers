/*
 * 中文接口说明：认证主体句柄是不透明、引用计数管理的服务端身份对象。
 * 普通业务调用方只能持有和释放句柄，不能自行构造或修改主体 ID/授权版本。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PRINCIPAL_H
#define CERTSERVERS_MODULES_IDENTITY_PRINCIPAL_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cis_auth_principal cis_auth_principal_t;

/* 增加句柄引用；调用方必须已经持有一个有效引用。 */
void cis_auth_principal_retain(cis_auth_principal_t *principal);

/* 释放一个句柄引用；最后一个引用释放时销毁对象。 */
void cis_auth_principal_release(cis_auth_principal_t *principal);

#ifdef __cplusplus
}
#endif
#endif
