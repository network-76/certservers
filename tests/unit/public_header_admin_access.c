/* 中文说明：验证管理员权限管理应用服务公共头文件可独立包含。 */
#include "certservers/application/admin_access.h"
int main(void) { return CIS_ADMIN_ACCESS_REVOKE_ROLE == 9 ? 0 : 1; }
