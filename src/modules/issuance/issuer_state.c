/* 中文领域实现：集中约束签发实例生命周期，避免 Repository 任意改写状态。 */
#include "certservers/modules/issuance/domain/issuer_state.h"
#include <stdio.h>
#include <string.h>
/* 将状态枚举映射为数据库稳定值；未知枚举返回 NULL。 */
const char *cis_issuer_state_name(cis_issuer_state_t state)
{
    switch (state) {
    case CIS_ISSUER_STATE_DRAFT: return "DRAFT";
    case CIS_ISSUER_STATE_KEY_READY: return "KEY_READY";
    case CIS_ISSUER_STATE_ACTIVE: return "ACTIVE";
    case CIS_ISSUER_STATE_SUSPENDED: return "SUSPENDED";
    case CIS_ISSUER_STATE_RETIRED: return "RETIRED";
    default: return NULL;
    }
}
/* 验证唯一允许的状态迁移；重复迁移和终态回退均拒绝。 */
cis_status_t cis_issuer_state_transition(cis_issuer_state_t current,
                                         cis_issuer_state_t next,
                                         cis_error_t *error)
{
    int allowed = 0;
    if (cis_issuer_state_name(current) == NULL ||
        cis_issuer_state_name(next) == NULL) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INVALID_ARGUMENT;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "issuance.state.unknown");
        }
        return CIS_ERR_INVALID_ARGUMENT;
    }
    switch (current) {
    case CIS_ISSUER_STATE_DRAFT:
        allowed = next == CIS_ISSUER_STATE_KEY_READY ||
                  next == CIS_ISSUER_STATE_RETIRED;
        break;
    case CIS_ISSUER_STATE_KEY_READY:
        allowed = next == CIS_ISSUER_STATE_ACTIVE ||
                  next == CIS_ISSUER_STATE_RETIRED;
        break;
    case CIS_ISSUER_STATE_ACTIVE:
        allowed = next == CIS_ISSUER_STATE_SUSPENDED ||
                  next == CIS_ISSUER_STATE_RETIRED;
        break;
    case CIS_ISSUER_STATE_SUSPENDED:
        allowed = next == CIS_ISSUER_STATE_ACTIVE ||
                  next == CIS_ISSUER_STATE_RETIRED;
        break;
    case CIS_ISSUER_STATE_RETIRED:
    default:
        allowed = 0;
        break;
    }
    if (!allowed) {
        if (error != NULL) {
            memset(error, 0, sizeof(*error));
            error->code = CIS_ERR_INVALID_STATE;
            (void)snprintf(error->message_key, sizeof(error->message_key),
                           "%s", "issuance.state.transition_forbidden");
        }
        return CIS_ERR_INVALID_STATE;
    }
    if (error != NULL) {
        memset(error, 0, sizeof(*error));
        error->code = CIS_OK;
        (void)snprintf(error->message_key, sizeof(error->message_key), "%s", "ok");
    }
    return CIS_OK;
}
