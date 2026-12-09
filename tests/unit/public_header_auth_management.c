/* 中文说明：验证管理员权限管理 Repository 公共头文件可独立包含。 */
#include "certservers/repository/auth_management.h"
int main(void) { return CIS_AUTH_MANAGEMENT_PAGE_MAX == 100U ? 0 : 1; }
