/* 中文说明：验证管理员权限管理 Repository 公共头文件可独立包含。 */
#include "certservers/repository/auth_management.h"

_Static_assert(CIS_AUTH_MANAGEMENT_PAGE_MAX == 100U,
               "管理员权限管理分页上限应保持为 100");
