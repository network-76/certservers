/* 中文领域接口：签发实例生命周期状态及允许的状态迁移。 */
#ifndef CERTSERVERS_MODULES_ISSUANCE_DOMAIN_ISSUER_STATE_H
#define CERTSERVERS_MODULES_ISSUANCE_DOMAIN_ISSUER_STATE_H
#include "certservers/common/error.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef enum {
    CIS_ISSUER_STATE_DRAFT = 1,
    CIS_ISSUER_STATE_KEY_READY = 2,
    CIS_ISSUER_STATE_ACTIVE = 3,
    CIS_ISSUER_STATE_SUSPENDED = 4,
    CIS_ISSUER_STATE_RETIRED = 5
} cis_issuer_state_t;
/* 只允许显式定义的单向迁移；RETIRED 是终态，不允许重新启用。 */
cis_status_t cis_issuer_state_transition(cis_issuer_state_t current,
                                         cis_issuer_state_t next,
                                         cis_error_t *error);
const char *cis_issuer_state_name(cis_issuer_state_t state);
#ifdef __cplusplus
}
#endif
#endif
