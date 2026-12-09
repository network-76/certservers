/*
 * 中文接口说明：CIS 进程级依赖装配入口。
 * 统一拥有配置、数据库连接池、目录认证和可选认证服务集合；
 * HTTP 传输层只借用本接口提供的服务配置与健康状态。
 */
#ifndef CERTSERVERS_BOOTSTRAP_RUNTIME_H
#define CERTSERVERS_BOOTSTRAP_RUNTIME_H
#include "certservers/common/error.h"
#include "certservers/common/status.h"
#include "certservers/api/health.h"
#include "certservers/platform/http/server.h"
#include "certservers/runtime/authentication.h"
#include "certservers/modules/key/application/key_service.h"
#include "certservers/modules/key/providers/filesystem_backup_storage.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct cis_bootstrap_runtime cis_bootstrap_runtime_t;
/* 读取指定配置文件并按依赖顺序创建全部运行时服务。 */
cis_status_t cis_bootstrap_runtime_create(
    const char *config_path, cis_bootstrap_runtime_t **out_runtime,
    cis_error_t *out_error);
/* 按依赖逆序释放运行时服务；数据库关闭失败时返回错误且保留运行时对象。 */
cis_status_t cis_bootstrap_runtime_destroy(
    cis_bootstrap_runtime_t *runtime, cis_error_t *out_error);
/* 返回供 HTTP 服务使用的配置；其字符串由运行时对象持有。 */
const cis_http_server_config_t *cis_bootstrap_http_config(
    const cis_bootstrap_runtime_t *runtime);
/* 返回只读健康状态；对象由运行时持有。 */
const cis_api_health_state_t *cis_bootstrap_health_state(
    const cis_bootstrap_runtime_t *runtime);
/* 返回认证服务集合的借用指针；未启用完整认证构建时返回 NULL。 */
cis_runtime_authentication_t *cis_bootstrap_authentication(
    cis_bootstrap_runtime_t *runtime);
/* 返回已完成启动自检的密钥服务借用指针；未启用时返回 NULL。 */
cis_key_service_t *cis_bootstrap_key_service(cis_bootstrap_runtime_t *runtime);
/* 返回已初始化的密钥备份密文存储端口；未启用密钥服务时返回 NULL。 */
cis_key_backup_storage_t *cis_bootstrap_key_backup_storage(cis_bootstrap_runtime_t *runtime);
#ifdef __cplusplus
}
#endif
#endif
