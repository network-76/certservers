/* 公共审计查询 API 头文件独立包含编译检查。 */
#include "certservers/api/audit.h"
int cis_public_header_api_audit(void)
{
    cis_api_audit_handle(NULL, NULL, NULL);
    return 0;
}
