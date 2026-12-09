/* 中文测试说明：验证签发应用服务拒绝缺少数据库、密钥和策略依赖的请求。 */
#include "certservers/modules/issuance/application/issuance_service.h"
#include <stdio.h>

/* 验证缺少关键依赖时签发应用服务拒绝执行。 */
int main(void)
{
    cis_mut_bytes_t certificate = {NULL, 0U, 0U};
    cis_error_t error = {0};
    if (cis_issuance_service_issue_sm2(
        NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL,
        &certificate, &error)!= CIS_ERR_INVALID_ARGUMENT) return 1;
    (void)printf("issuance service argument contract ready\n");
    return 0;
}
