/* 中文测试说明：验证 bootstrap 对非法参数的早期拒绝和输出句柄清理。 */
#include "certservers/bootstrap/runtime.h"
#include <string.h>

/* 验证空配置路径不会创建部分运行时对象。 */
int main(void)
{
    cis_bootstrap_runtime_t *runtime = (cis_bootstrap_runtime_t *)1;
    cis_error_t error;
    cis_status_t status;
    memset(&error, 0, sizeof(error));
    status = cis_bootstrap_runtime_create(NULL, &runtime, &error);
    if (status != CIS_ERR_INVALID_ARGUMENT || runtime != NULL ||
        strcmp(error.message_key, "bootstrap.arguments.invalid") != 0) return 1;
    return 0;
}
