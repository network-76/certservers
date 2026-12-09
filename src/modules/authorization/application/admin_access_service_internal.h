/* 中文内部接口：管理员权限管理应用服务私有状态。 */
#ifndef CIS_ADMIN_ACCESS_SERVICE_INTERNAL_H
#define CIS_ADMIN_ACCESS_SERVICE_INTERNAL_H
#include "certservers/modules/authorization/application/admin_access.h"
struct cis_admin_access_service {
    cis_db_t *db;
};
#endif
