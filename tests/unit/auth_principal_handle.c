/*
 * 单元测试目的：验证不透明主体句柄的创建、引用计数、显式失效和失效后拒绝。
 * 测试通过内部头文件模拟认证模块创建句柄；生产业务代码不获得构造入口。
 */
#include "principal_internal.h"
#include <stdio.h>

int main(void)
{
    cis_auth_principal_t *principal = NULL;
    cis_error_t error;
    uint64_t principal_id = 0U;
    uint64_t authz_version = 0U;
    if (cis_auth_principal_create_internal(42U, 7U, &principal, &error) != CIS_OK ||
        principal == NULL) {
        fputs("principal handle creation failed\n", stderr);
        return 1;
    }
    if (cis_auth_principal_snapshot_internal(principal, &principal_id,
            &authz_version, &error) != CIS_OK ||
        principal_id != 42U || authz_version != 7U) {
        fputs("principal handle snapshot mismatch\n", stderr);
        cis_auth_principal_release(principal);
        return 1;
    }
    cis_auth_principal_retain(principal);
    cis_auth_principal_invalidate_internal(principal);
    if (cis_auth_principal_snapshot_internal(principal, &principal_id,
            &authz_version, &error) != CIS_ERR_INVALID_STATE) {
        fputs("invalidated principal handle was accepted\n", stderr);
        cis_auth_principal_release(principal);
        cis_auth_principal_release(principal);
        return 1;
    }
    cis_auth_principal_release(principal);
    cis_auth_principal_release(principal);
    puts("Auth principal handle: OK");
    return 0;
}
