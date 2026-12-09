/*
 * 中文测试说明：请求级授权事务适配器的参数校验与空资源清理测试。
 * 数据库授权并发语义由 authz_application_integration 使用真实 MariaDB 覆盖。
 */
#include "certservers/api/authorization.h"

#include <stdio.h>
#include <string.h>

/* 验证无效输入被拒绝，且失败时不会向调用方泄漏事务句柄。 */
static int test_begin_rejects_missing_context(void)
{
    cis_db_txn_t *txn = (cis_db_txn_t *)1;
    cis_error_t error;
    cis_status_t status;
    memset(&error, 0, sizeof(error));
    status = cis_api_authorization_begin(
        NULL, NULL, (cis_str_view_t){"certificate.issue", 18U},
        (cis_str_view_t){"certificate", 11U}, NULL, &txn, &error);
    return status == CIS_ERR_INVALID_ARGUMENT && txn == NULL &&
        strcmp(error.message_key, "api.authorization.invalid_arguments") == 0;
}

/* 验证提交接口拒绝空事务并返回稳定错误。 */
static int test_commit_rejects_null(void)
{
    cis_error_t error;
    cis_status_t status;
    memset(&error, 0, sizeof(error));
    status = cis_api_authorization_commit(NULL, &error);
    return status == CIS_ERR_INVALID_ARGUMENT &&
        strcmp(error.message_key, "api.authorization.invalid_commit") == 0;
}

/* 验证回滚接口允许 NULL，便于调用方使用统一清理路径。 */
static int test_rollback_accepts_null(void)
{
    cis_api_authorization_rollback(NULL);
    return 1;
}

/* 执行本测试文件中的全部断言并输出适合 CI 的结果。 */
int main(void)
{
    if (!test_begin_rejects_missing_context() ||
        !test_commit_rejects_null() || !test_rollback_accepts_null()) {
        fputs("api_authorization_smoke: FAILED\n", stderr);
        return 1;
    }
    puts("api_authorization_smoke: PASS");
    return 0;
}
