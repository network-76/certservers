/*
 * 中文接口说明：审计 Repository 只追加事件，不提供修改或删除接口。
 * 成功业务变更的事件必须与业务写入使用同一个调用方事务；失败事件应在
 * 业务事务回滚后通过独立事务追加。所有字符串视图仅在本次调用期间借用。
 */
#ifndef CERTSERVERS_REPOSITORY_AUDIT_H
#define CERTSERVERS_REPOSITORY_AUDIT_H

#include "certservers/db/db.h"
#include "certservers/common/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CIS_AUDIT_ACTOR_ID_MAX 128U
#define CIS_AUDIT_ACTION_CODE_MAX 96U
#define CIS_AUDIT_OBJECT_TYPE_MAX 64U
#define CIS_AUDIT_OBJECT_ID_MAX 128U
#define CIS_AUDIT_SOURCE_ADDRESS_MAX 64U
#define CIS_AUDIT_REQUEST_ID_MAX 64U
#define CIS_AUDIT_CORRELATION_ID_MAX 64U
#define CIS_AUDIT_METADATA_MAX 16384U

typedef enum {
    CIS_AUDIT_ACTOR_USER = 1,
    CIS_AUDIT_ACTOR_SYSTEM_TASK = 2,
    CIS_AUDIT_ACTOR_INTERNAL_SERVICE = 3
} cis_audit_actor_type_t;

typedef enum {
    CIS_AUDIT_RESULT_SUCCESS = 1,
    CIS_AUDIT_RESULT_FAILURE = 2,
    CIS_AUDIT_RESULT_DENIED = 3
} cis_audit_result_t;

typedef struct {
    cis_timestamp_t occurred_at_utc_ms;
    cis_audit_actor_type_t actor_type;
    cis_str_view_t actor_id;
    cis_str_view_t action_code;
    cis_str_view_t object_type;
    /* object_id、source_address、request_id、correlation_id、metadata 可为空。 */
    cis_str_view_t object_id;
    cis_audit_result_t result_code;
    cis_str_view_t source_address;
    cis_str_view_t request_id;
    cis_str_view_t correlation_id;
    cis_str_view_t metadata_json;
} cis_audit_event_t;

/*
 * 在调用方事务中追加单条事件。metadata_json 若提供，必须是 JSON 对象，
 * 最大 16 KiB；不得包含密码、令牌、私钥、完整请求体等秘密数据。
 * 成功时返回自增事件 ID；函数不提交事务，调用方负责提交或回滚。
 */
cis_status_t cis_audit_append_event(
    cis_db_txn_t *txn,
    const cis_audit_event_t *event,
    uint64_t *out_event_id,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_REPOSITORY_AUDIT_H */
