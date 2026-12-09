/* 中文说明：验证管理员权限管理应用服务公共头文件可独立包含。 */
#include "certservers/application/admin_access.h"

_Static_assert(CIS_ADMIN_ACCESS_REVOKE_ROLE == 9,
               "管理员权限管理角色撤销操作编号应保持稳定");
