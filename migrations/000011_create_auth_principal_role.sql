CREATE TABLE cis_auth_principal_role (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    principal_id BIGINT UNSIGNED NOT NULL,
    role_id BIGINT UNSIGNED NOT NULL,
    scope_type TINYINT UNSIGNED NOT NULL,
    scope_object_id VARCHAR(128) COLLATE utf8mb4_bin NOT NULL DEFAULT '',
    enabled TINYINT UNSIGNED NOT NULL DEFAULT 1,
    valid_from DATETIME(6) NULL,
    valid_until DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_auth_principal_role_scope
        (principal_id, role_id, scope_type, scope_object_id),
    KEY idx_cis_auth_principal_role_active
        (principal_id, enabled, valid_from, valid_until),
    KEY idx_cis_auth_principal_role_role_scope
        (role_id, scope_type, scope_object_id),
    CONSTRAINT fk_cis_auth_principal_role_principal
        FOREIGN KEY (principal_id) REFERENCES cis_auth_principal (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_cis_auth_principal_role_role
        FOREIGN KEY (role_id) REFERENCES cis_auth_role (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;