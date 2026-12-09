/*
 * 中文内部接口说明：仅认证/会话模块和权限组件内部使用。
 * 该头文件不安装、不放入公共 include 目录，禁止 API 适配层包含。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PRINCIPAL_INTERNAL_H
#define CERTSERVERS_MODULES_IDENTITY_PRINCIPAL_INTERNAL_H

#include <stdint.h>
#include "certservers/modules/identity/principal.h"
#include "certservers/common/error.h"
#include "certservers/common/status.h"

/* 认证模块在认证成功并读取主体当前授权版本后创建句柄。 */
cis_status_t cis_auth_principal_create_internal(
    uint64_t principal_id, uint64_t authz_version,
    cis_auth_principal_t **out_principal, cis_error_t *out_error);

/* 会话注销、认证状态撤销或授权版本变化时使当前句柄失效。 */
void cis_auth_principal_invalidate_internal(cis_auth_principal_t *principal);

/* 权限组件读取服务端主体快照；失效句柄返回 CIS_ERR_INVALID_STATE。 */
cis_status_t cis_auth_principal_snapshot_internal(
    const cis_auth_principal_t *principal,
    uint64_t *out_principal_id, uint64_t *out_authz_version,
    cis_error_t *out_error);

#endif
