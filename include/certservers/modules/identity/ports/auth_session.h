/*
 * 中文接口说明：认证会话持久化 Repository。
 * 本层只保存/读取令牌摘要和会话状态；不生成随机令牌、不计算摘要、不创建主体句柄。
 * 所有操作借用调用方事务，调用方负责提交/回滚。
 */
#ifndef CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_SESSION_H
#define CERTSERVERS_MODULES_IDENTITY_PORTS_AUTH_SESSION_H

#include <stdint.h>
#include "certservers/common/bytes.h"
#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_AUTH_SESSION_TOKEN_HASH_SIZE 32U

typedef struct {
    uint64_t id;
    uint64_t principal_id;
    uint64_t authz_version;
    uint8_t authn_method;
} cis_auth_session_record_t;

/* 创建会话；token_hash 必须为 32 字节摘要，TTL 以秒计。 */
cis_status_t cis_auth_session_repository_create(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint64_t principal_id, uint64_t authz_version, uint8_t authn_method,
    uint32_t idle_timeout_seconds, uint32_t absolute_timeout_seconds,
    cis_str_view_t client_metadata, uint64_t *out_session_id,
    cis_error_t *out_error);

/* 只读取未撤销且未过期的会话；无效或过期令牌统一返回 NOT_FOUND。 */
cis_status_t cis_auth_session_repository_find_active(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    cis_auth_session_record_t *out_record, cis_error_t *out_error);

/* 更新最近活动时间和空闲截止时间，且绝不延长绝对有效期。 */
cis_status_t cis_auth_session_repository_touch(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint32_t idle_timeout_seconds, cis_error_t *out_error);

/* 撤销指定会话；已不存在或已撤销的会话返回 NOT_FOUND。 */
cis_status_t cis_auth_session_repository_revoke(
    cis_db_txn_t *txn, cis_bytes_view_t token_hash,
    uint8_t revoke_reason, cis_error_t *out_error);

/* 撤销指定主体的全部活动会话，并返回实际撤销数量。 */
cis_status_t cis_auth_session_repository_revoke_principal(
    cis_db_txn_t *txn, uint64_t principal_id, uint8_t revoke_reason,
    uint64_t *out_revoked_count, cis_error_t *out_error);

#ifdef __cplusplus
}
#endif
#endif
