/*
 * 中文接口说明：审计 Repository 只追加事件，不提供修改或删除接口。
 * 成功业务变更的事件必须与业务写入使用同一个调用方事务；失败事件应在
 * 业务事务回滚后通过独立事务追加。所有字符串视图仅在本次调用期间借用。
 */
#ifndef CERTSERVERS_MODULES_AUDIT_PORTS_AUDIT_H

#include <stddef.h>
#define CERTSERVERS_MODULES_AUDIT_PORTS_AUDIT_H

#include "certservers/platform/database/db.h"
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

#define CIS_AUDIT_QUERY_PAGE_MAX 200U

typedef struct {
    /* 时间边界均为 UTC Unix 毫秒；0 表示不限制。 */
    cis_timestamp_t from_utc_ms;
    cis_timestamp_t to_utc_ms;
    /* actor_type/result_code 为 0 时不筛选。 */
    cis_audit_actor_type_t actor_type;
    cis_audit_result_t result_code;
    cis_str_view_t actor_id;
    cis_str_view_t action_code;
    cis_str_view_t object_type;
    cis_str_view_t object_id;
    /* 游标采用上一页最后一条记录的时间和 ID，必须同时提供。 */
    cis_timestamp_t before_utc_ms;
    uint64_t before_event_id;
    size_t page_size;
} cis_audit_query_filter_t;

/*
 * 查询回调中的字符串视图仅在回调执行期间有效，调用方需要长期保存时
 * 必须自行复制。回调返回非 CIS_OK 将终止查询并向上传递该状态。
 */
typedef cis_status_t (*cis_audit_query_callback_t)(
    uint64_t event_id,
    const cis_audit_event_t *event,
    void *user_data,
    cis_error_t *out_error
);

/*
 * 在调用方只读事务中按 occurred_at DESC、id DESC 查询。
 * out_has_more 为真时，使用 out_next_* 作为下一页 before 游标。
 * 不执行 COUNT(*)，避免大表分页时产生额外全表统计成本。
 */
cis_status_t cis_audit_query_page(
    cis_db_txn_t *txn,
    const cis_audit_query_filter_t *filter,
    cis_audit_query_callback_t callback,
    void *user_data,
    uint8_t *out_has_more,
    cis_timestamp_t *out_next_utc_ms,
    uint64_t *out_next_event_id,
    cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_MODULES_AUDIT_PORTS_AUDIT_H */
