INSERT INTO cis_auth_role_permission (role_id, permission_id)
SELECT r.id, p.id
FROM cis_auth_role AS r
CROSS JOIN cis_auth_permission AS p
WHERE r.role_code = 'administrator'
   OR (r.role_code = 'operator'
       AND p.permission_code IN ('certificate.issue', 'certificate.revoke.execute'))
   OR (r.role_code = 'auditor'
       AND p.permission_code = 'audit.event.read');