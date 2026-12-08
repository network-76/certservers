/*
 * 中文模块说明：认证主体句柄的生命周期管理。
 * 句柄仅保存服务端主体 ID、授权版本和失效标记，不保存密码或会话令牌。
 * 主体 ID/授权版本只在内部工厂创建时写入，业务模块不能直接构造。
 */
#include "principal_internal.h"

#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

struct cis_auth_principal {
    atomic_uint reference_count;
    atomic_bool invalidated;
    uint64_t principal_id;
    uint64_t authz_version;
};

/* 设置主体句柄错误，不暴露内部结构或认证材料。 */
static void principal_error(cis_error_t *error, cis_status_t status,
                            const char *key)
{
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = status;
    (void)snprintf(error->message_key, sizeof(error->message_key), "%s", key);
}

/* 由认证模块在完成身份验证后创建；公共头文件不提供构造入口。 */
cis_status_t cis_auth_principal_create_internal(
    uint64_t principal_id, uint64_t authz_version,
    cis_auth_principal_t **out_principal, cis_error_t *out_error)
{
    cis_auth_principal_t *principal;
    if (out_principal != NULL) *out_principal = NULL;
    if (principal_id == 0U || out_principal == NULL) {
        principal_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_principal.invalid_create_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    principal = (cis_auth_principal_t *)calloc(1U, sizeof(*principal));
    if (principal == NULL) {
        principal_error(out_error, CIS_ERR_RESOURCE_EXHAUSTED,
                        "auth_principal.allocation_failed");
        return CIS_ERR_RESOURCE_EXHAUSTED;
    }
    atomic_init(&principal->reference_count, 1U);
    atomic_init(&principal->invalidated, 0);
    principal->principal_id = principal_id;
    principal->authz_version = authz_version;
    principal_error(out_error, CIS_OK, "ok");
    *out_principal = principal;
    return CIS_OK;
}

/* 增加引用；达到计数上限时保持饱和，避免整数回绕导致提前释放。 */
void cis_auth_principal_retain(cis_auth_principal_t *principal)
{
    unsigned int current;
    if (principal == NULL) return;
    current = atomic_load_explicit(&principal->reference_count,
                                   memory_order_relaxed);
    while (current != UINT_MAX) {
        if (atomic_compare_exchange_weak_explicit(
                &principal->reference_count, &current, current + 1U,
                memory_order_relaxed, memory_order_relaxed))
            return;
    }
}

/* 释放一个引用；最后一个引用释放时清理内部字段并销毁句柄。 */
void cis_auth_principal_release(cis_auth_principal_t *principal)
{
    if (principal == NULL) return;
    if (atomic_fetch_sub_explicit(&principal->reference_count, 1U,
                                  memory_order_acq_rel) == 1U) {
        principal->principal_id = 0U;
        principal->authz_version = 0U;
        atomic_store_explicit(&principal->invalidated, 1,
                              memory_order_release);
        free(principal);
    }
}

/* 会话模块撤销句柄时设置原子失效标记，其他持有者会立即观察到。 */
void cis_auth_principal_invalidate_internal(cis_auth_principal_t *principal)
{
    if (principal != NULL)
        atomic_store_explicit(&principal->invalidated, 1,
                              memory_order_release);
}

/* 读取不可变主体快照；已失效句柄不能继续进入授权流程。 */
cis_status_t cis_auth_principal_snapshot_internal(
    const cis_auth_principal_t *principal,
    uint64_t *out_principal_id, uint64_t *out_authz_version,
    cis_error_t *out_error)
{
    if (out_principal_id != NULL) *out_principal_id = 0U;
    if (out_authz_version != NULL) *out_authz_version = 0U;
    if (principal == NULL || out_principal_id == NULL ||
        out_authz_version == NULL) {
        principal_error(out_error, CIS_ERR_INVALID_ARGUMENT,
                        "auth_principal.invalid_snapshot_arguments");
        return CIS_ERR_INVALID_ARGUMENT;
    }
    if (atomic_load_explicit(&principal->invalidated, memory_order_acquire)) {
        principal_error(out_error, CIS_ERR_INVALID_STATE,
                        "auth_principal.invalidated");
        return CIS_ERR_INVALID_STATE;
    }
    *out_principal_id = principal->principal_id;
    *out_authz_version = principal->authz_version;
    principal_error(out_error, CIS_OK, "ok");
    return CIS_OK;
}
