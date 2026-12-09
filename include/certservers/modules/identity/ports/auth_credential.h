/*
 * 中文接口说明：本地管理账号凭据 Repository。
 * 密码哈希仅供认证模块在回调期间读取；本层不验证密码、不生成哈希、不接收明文密码。
 * 查询使用 FOR UPDATE，认证流程应在读写事务中完成验证及失败/成功状态更新。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_CREDENTIAL_H
#define CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_CREDENTIAL_H

#include <stdint.h>
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t principal_id;
    uint8_t principal_enabled;
    uint8_t account_status;
    uint32_t failed_login_count;
    uint8_t locked_now;
    cis_str_view_t password_hash;
} cis_auth_credential_record_t;

/* 密码哈希视图仅在回调期间有效，回调不得保存底层指针。 */
typedef cis_status_t (*cis_auth_credential_callback_t)(
    const cis_auth_credential_record_t *record,
    void *user_data,
    cis_error_t *out_error);

/* 按登录名读取并锁定凭据记录；未知账号返回 NOT_FOUND。 */
cis_status_t cis_auth_credential_repository_find_for_update(
    cis_db_txn_t *txn, cis_str_view_t login_name,
    cis_auth_credential_callback_t callback, void *user_data,
    cis_error_t *out_error);

/* 原子增加失败次数；达到阈值后设置临时锁定状态。 */
cis_status_t cis_auth_credential_repository_record_failure(
    cis_db_txn_t *txn, uint64_t principal_id,
    uint32_t failure_threshold, uint32_t lock_seconds,
    uint32_t *out_failed_count, uint8_t *out_locked,
    cis_error_t *out_error);

/* 成功认证后清零失败次数并更新最近登录时间；不会解锁永久禁用账号。 */
cis_status_t cis_auth_credential_repository_record_success(
    cis_db_txn_t *txn, uint64_t principal_id, cis_error_t *out_error);

/*
 * 成功认证后渐进升级密码哈希；old_hash 用于条件更新，避免覆盖并发密码修改。
 * 本操作不改变主体授权版本，因为只是同一密码的存储编码升级。
 */
cis_status_t cis_auth_credential_repository_update_password_hash(
    cis_db_txn_t *txn, uint64_t principal_id,
    cis_str_view_t old_hash, cis_str_view_t new_hash,
    cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
