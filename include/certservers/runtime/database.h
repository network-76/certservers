/*
 * 中文接口说明：从 cis.conf 装载数据库连接配置并管理连接池生命周期。
 * 数据库密码只从受保护文件读取，连接池由运行时层拥有。
 */
#ifndef CERTSERVERS_RUNTIME_DATABASE_H
#define CERTSERVERS_RUNTIME_DATABASE_H
#include <stdint.h>
#include "certservers/common/error.h"
#include "certservers/common/status.h"
#include "certservers/platform/config/config.h"
#include "certservers/platform/database/db.h"
#ifdef __cplusplus
extern "C" {
#endif
/* 从 [database] 配置创建 MariaDB Unix Socket 连接池。 */
cis_status_t cis_runtime_database_open_from_config(
    const cis_config_t *config, cis_db_t **out_db, cis_error_t *out_error);
/* 等待连接池中的活动事务结束并释放连接池；关闭失败时保留对象。 */
cis_status_t cis_runtime_database_close(
    cis_db_t *db, uint32_t timeout_ms, cis_error_t *out_error);
#ifdef __cplusplus
}
#endif
#endif
