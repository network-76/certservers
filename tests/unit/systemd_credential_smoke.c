/* 中文测试说明：验证 systemd 在线保护凭据适配器初始化和文件名约束。 */
#include "certservers/modules/key/providers/systemd_credential.h"
#include <string.h>

/* 验证合法凭据名称可初始化，含路径分隔符的名称被拒绝。 */
int main(void)
{
    cis_systemd_credential_provider_t provider;
    cis_online_protector_t protector;
    cis_error_t error;
    memset(&provider, 0, sizeof(provider));
    memset(&protector, 0, sizeof(protector));
    if (cis_systemd_credential_provider_init(
        &provider, &protector, "cis-online-protection-key", &error) != CIS_OK) return 1;
    if (protector.unlock == NULL || protector.lock == NULL ||
        protector.context != &provider) return 2;
    if (cis_systemd_credential_provider_init(
        &provider, &protector, "../secret", &error) != CIS_ERR_INVALID_ARGUMENT) return 3;
    return 0;
}
