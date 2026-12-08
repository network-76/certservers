/*
 * 中文接口说明：首次管理员安全初始化应用服务。
 * 本接口仅在尚无任何本地管理账号和全局管理员分配时创建首位管理员；不提供公开注册能力。
 */
#ifndef CERTSERVERS_APPLICATION_ADMIN_BOOTSTRAP_H
#define CERTSERVERS_APPLICATION_ADMIN_BOOTSTRAP_H

#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/config/password_hash.h"
#include "certservers/db/db.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * 在数据库中原子创建首位本地管理员。密码明文仅在本次函数调用内用于派生哈希。
 * display_name 可为空；成功后返回主体 ID，不自动创建登录会话。
 */
cis_status_t cis_admin_bootstrap_first(
    cis_db_t *db, const cis_password_hash_config_t *password_policy,
    cis_str_view_t login_name, cis_bytes_view_t password,
    cis_str_view_t display_name, uint64_t *out_principal_id,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
