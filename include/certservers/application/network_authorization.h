/*
 * 中文接口说明：应用服务拥有数据库事务，负责协调业务 Repository 与审计
 * Repository。成功事件与业务变更同事务提交；审计写入失败时业务变更回滚。
 */
#ifndef CERTSERVERS_APPLICATION_NETWORK_AUTHORIZATION_H
#define CERTSERVERS_APPLICATION_NETWORK_AUTHORIZATION_H

#include "certservers/repository/network_authorization.h"
#include "certservers/repository/audit.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    cis_audit_actor_type_t actor_type;
    cis_str_view_t actor_id;
    cis_str_view_t source_address;
    cis_str_view_t request_id;
    cis_str_view_t correlation_id;
} cis_operation_context_t;

/* 创建 AS 网络，并将创建成功事件与业务写入放在同一事务提交。 */
cis_status_t cis_network_service_create_as_network(
    cis_db_t *db,
    const cis_as_network_input_t *input,
    const cis_operation_context_t *context,
    uint64_t *out_network_id,
    cis_error_t *out_error
);

/* 启用或停用 AS 网络，并原子追加对应审计事件。 */
cis_status_t cis_network_service_set_as_network_enabled(
    cis_db_t *db,
    uint64_t network_id,
    uint8_t enabled,
    const cis_operation_context_t *context,
    cis_error_t *out_error
);

/* 设置目录组到 AS 网络的授权状态，并原子追加审计事件。 */
cis_status_t cis_network_service_set_group_network(
    cis_db_t *db,
    uint64_t directory_group_id,
    uint64_t as_network_id,
    uint8_t enabled,
    const cis_operation_context_t *context,
    cis_error_t *out_error
);

/* 目录来源启停与审计事件在同一事务提交。 */
cis_status_t cis_directory_service_set_source_enabled(
    cis_db_t *db,
    uint64_t source_id,
    uint8_t enabled,
    const cis_operation_context_t *context,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_APPLICATION_NETWORK_AUTHORIZATION_H */
