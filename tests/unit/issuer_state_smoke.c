/* 中文单元测试：覆盖签发实例状态机的正常迁移、非法回退和终态约束。 */
#include "certservers/modules/issuance/domain/issuer_state.h"
/* 验证签发实例状态机的合法迁移、非法回退和终态约束。 */
int main(void)
{
    cis_error_t error = {0};
    if (cis_issuer_state_transition(CIS_ISSUER_STATE_DRAFT,
        CIS_ISSUER_STATE_KEY_READY, &error) != CIS_OK) return 1;
    if (cis_issuer_state_transition(CIS_ISSUER_STATE_ACTIVE,
        CIS_ISSUER_STATE_DRAFT, &error) != CIS_ERR_INVALID_STATE) return 2;
    if (cis_issuer_state_transition(CIS_ISSUER_STATE_RETIRED,
        CIS_ISSUER_STATE_ACTIVE, &error) != CIS_ERR_INVALID_STATE) return 3;
    if (cis_issuer_state_transition((cis_issuer_state_t)99,
        CIS_ISSUER_STATE_ACTIVE, &error) != CIS_ERR_INVALID_ARGUMENT) return 4;
    return 0;
}
