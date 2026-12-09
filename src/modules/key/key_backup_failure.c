/* 中文模块说明：实现备份创建失败后的显式状态迁移。 */
#include "certservers/modules/key/ports/key_backup.h"

#include <stdio.h>
#include <string.h>

/* 将仍处于 CREATING 的备份副本标记为 FAILED，避免失败记录被误认为可恢复。 */
cis_status_t cis_key_backup_mark_creation_failed(
    cis_db_txn_t *txn,
    cis_key_backup_update_state_fn update_state,
    cis_str_view_t backup_id,
    cis_error_t *error)
{
    if (txn == NULL || update_state == NULL ||
        backup_id.data == NULL || backup_id.len != 36U ||
        memchr(backup_id.data, '\0', backup_id.len) != NULL) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INVALID_ARGUMENT;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "key.backup.creation_failed.invalid");
        }
        return CIS_ERR_INVALID_ARGUMENT;
    }

    return update_state(txn, backup_id,
                        (cis_str_view_t){"CREATING", 8U},
                        (cis_str_view_t){"FAILED", 6U}, error);
}
