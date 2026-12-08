INSERT INTO cis_auth_permission
    (permission_code, resource_type, action_code, description)
VALUES
    ('audit.event.read', 'audit_event', 'read', '查询审计事件及详情'),
    ('certificate.issue', 'certificate', 'issue', '执行证书签发'),
    ('certificate.revoke.execute', 'certificate', 'revoke_execute', '执行证书吊销'),
    ('admin.account.manage', 'admin_account', 'manage', '管理本地管理账号'),
    ('auth.principal.manage', 'auth_principal', 'manage', '管理身份主体'),
    ('auth.role.manage', 'auth_role', 'manage', '管理角色及角色权限关联'),
    ('auth.assignment.manage', 'auth_assignment', 'manage', '管理主体角色分配'),
    ('key.manage', 'key', 'manage', '管理密钥'),
    ('key.backup', 'key', 'backup', '备份密钥'),
    ('key.restore', 'key', 'restore', '恢复密钥'),
    ('key.destroy', 'key', 'destroy', '销毁密钥');