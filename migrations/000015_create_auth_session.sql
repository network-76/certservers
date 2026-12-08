CREATE TABLE cis_auth_session (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    token_hash BINARY(32) NOT NULL,
    principal_id BIGINT UNSIGNED NOT NULL,
    authz_version BIGINT UNSIGNED NOT NULL,
    authn_method TINYINT UNSIGNED NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    last_seen_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    idle_expires_at DATETIME(6) NOT NULL,
    absolute_expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    revoke_reason TINYINT UNSIGNED NULL,
    client_metadata VARCHAR(512) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_auth_session_token_hash (token_hash),
    KEY idx_cis_auth_session_principal_active (principal_id, revoked_at, absolute_expires_at),
    KEY idx_cis_auth_session_idle_expiry (idle_expires_at),
    KEY idx_cis_auth_session_absolute_expiry (absolute_expires_at),
    CONSTRAINT fk_cis_auth_session_principal
        FOREIGN KEY (principal_id) REFERENCES cis_auth_principal (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
