#ifndef CERTSERVERS_MODULES_DIRECTORY_PORTS_DIRECTORY_H
#define CERTSERVERS_MODULES_DIRECTORY_PORTS_DIRECTORY_H

#include <stdint.h>

#include "certservers/platform/database/db.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    /* external_object_id 必须来自目录的稳定对象标识属性。 */
    cis_str_view_t external_object_id;
    /* 1=人员组，2=设备组；两类对象不得混用。 */
    uint8_t group_kind;
    cis_str_view_t display_name;
    /* DN 仅作为可更新的目录属性，不作为对象主键；NULL 表示未提供。 */
    cis_str_view_t distinguished_name;
} cis_directory_group_snapshot_t;

/*
 * 目录 Repository 只维护目录来源引用和组快照，不连接 LDAP。
 * 调用方应先在事务外获取完整目录快照，再在一个数据库事务中依次
 * 调用 sync_begin、sync_upsert_group（每个组一次）和 sync_complete。
 * 所有接口均借用调用方事务，不自行提交或回滚。
 */

/* 启用/停用目录来源；停用后相关组的网络授权判定会自动失败关闭。 */
cis_status_t cis_directory_set_source_enabled(
    cis_db_txn_t *txn, uint64_t source_id, uint8_t enabled,
    cis_error_t *out_error
);

/* 将该来源的旧组标记为本轮待同步；必须与本轮 upsert/complete 同事务。 */
cis_status_t cis_directory_sync_begin(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error
);

/* 按来源、组类型和稳定外部对象 ID 幂等写入目录组快照。 */
cis_status_t cis_directory_sync_upsert_group(
    cis_db_txn_t *txn, uint64_t source_id,
    const cis_directory_group_snapshot_t *group,
    cis_error_t *out_error
);

/* 成功完成全量快照后调用；未出现在快照中的旧组保持无效。 */
cis_status_t cis_directory_sync_complete(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error
);

/* 目录同步失败时在独立事务中调用，使该来源已有组全部失败关闭。 */
cis_status_t cis_directory_sync_mark_failed(
    cis_db_txn_t *txn, uint64_t source_id, cis_error_t *out_error
);

#ifdef __cplusplus
}
#endif

#endif /* CERTSERVERS_MODULES_DIRECTORY_PORTS_DIRECTORY_H */
