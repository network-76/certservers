CREATE TABLE cis_auth_principal (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    principal_type TINYINT UNSIGNED NOT NULL,
    identity_namespace VARCHAR(128) COLLATE utf8mb4_bin NOT NULL,
    external_subject_id VARCHAR(255) COLLATE utf8mb4_bin NOT NULL,
    display_name VARCHAR(128) NULL,
    enabled TINYINT UNSIGNED NOT NULL DEFAULT 1,
    authz_version BIGINT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_auth_principal_identity (identity_namespace, external_subject_id),
    KEY idx_cis_auth_principal_type_enabled (principal_type, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;