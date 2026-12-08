INSERT INTO cis_auth_role
    (role_code, role_name, description, is_builtin, enabled)
VALUES
    ('administrator', '管理员', '管理端全部已登记管理权限', 1, 1),
    ('operator', '操作员', '授权范围内的证书签发和吊销执行', 1, 1),
    ('auditor', '审计员', '全局只读查询安全审计事件', 1, 1);