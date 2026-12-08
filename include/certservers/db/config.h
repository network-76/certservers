/*
 * 中文接口说明：从 cis.conf 装载 MariaDB Unix Socket 连接配置。
 * 配置字符串借用 cis_config 对象；数据库密码由本对象安全读取并持有，调用方在
 * cis_db_open() 返回后应立即 clear，数据库层会复制并锁定其自身密码副本。
 */
#ifndef CERTSERVERS_DB_CONFIG_H
#define CERTSERVERS_DB_CONFIG_H

#include <stddef.h>
#include "certservers/config/config.h"
#include "certservers/db/db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_DB_PASSWORD_FILE_CAPACITY 4096U

typedef struct {
    cis_db_config_t connection;
    char password[CIS_DB_PASSWORD_FILE_CAPACITY];
    size_t password_length;
} cis_db_runtime_config_t;

/* 读取并校验 [database]，仅允许本机 Unix Socket 数据库连接。 */
cis_status_t cis_db_runtime_config_load(
    const cis_config_t *config,
    cis_db_runtime_config_t *out_config,
    cis_error_t *out_error);

/* 清理数据库密码并清零运行时配置；允许传入 NULL。 */
void cis_db_runtime_config_clear(cis_db_runtime_config_t *config);

#ifdef __cplusplus
}
#endif
#endif
