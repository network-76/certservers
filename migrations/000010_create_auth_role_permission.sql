CREATE TABLE cis_auth_role_permission (
    role_id BIGINT UNSIGNED NOT NULL,
    permission_id BIGINT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (role_id, permission_id),
    KEY idx_cis_auth_role_permission_permission (permission_id),
    CONSTRAINT fk_cis_auth_role_permission_role
        FOREIGN KEY (role_id) REFERENCES cis_auth_role (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_cis_auth_role_permission_permission
        FOREIGN KEY (permission_id) REFERENCES cis_auth_permission (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;