/*
 * 中文接口说明：本头文件定义身份与权限 Repository 的只读授权查询接口。
 * Repository 只负责从持久化模型判定角色、权限点和授权范围，不负责认证。
 */
#ifndef CERTSERVERS_MODULES_AUTHORIZATION_PORTS_AUTHORIZATION_H
#define CERTSERVERS_MODULES_AUTHORIZATION_PORTS_AUTHORIZATION_H

#include <stdint.h>

#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    CIS_AUTH_SCOPE_GLOBAL = 1,
    CIS_AUTH_SCOPE_AS_NETWORK = 2,
    CIS_AUTH_SCOPE_DIRECTORY_GROUP = 3
} cis_auth_scope_type_t;

typedef struct {
    cis_auth_scope_type_t type;
    cis_str_view_t object_id;
} cis_authz_scope_t;

/*
 * 锁定主体记录并核对可信句柄的授权版本。
 * 必须使用可写事务；行锁保持到调用方提交/回滚，以串行化授权检查与授权变更。
 * 主体不存在、已禁用或授权版本不一致时返回 CIS_ERR_INVALID_STATE。
 */
cis_status_t cis_authz_repository_lock_principal(
    cis_db_txn_t *txn,
    uint64_t principal_id,
    uint64_t expected_authz_version,
    cis_error_t *out_error
);

/*
 * 在调用方事务中检查主体是否拥有指定权限及范围。
 * principal_id 必须来自服务端可信身份主体记录，不能直接采用客户端输入。
 * 返回 CIS_OK 表示查询成功，out_allowed=0 表示明确拒绝；数据库错误单独返回。
 * 本函数不提交或回滚事务。
 */
cis_status_t cis_authz_repository_check(
    cis_db_txn_t *txn,
    uint64_t principal_id,
    cis_str_view_t permission_code,
    cis_str_view_t resource_type,
    const cis_authz_scope_t *scope,
    uint8_t *out_allowed,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_MODULES_AUTHORIZATION_PORTS_AUTHORIZATION_H */
