CREATE TABLE cis_admin_account (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    principal_id BIGINT UNSIGNED NOT NULL,
    login_name VARCHAR(128) NOT NULL,
    password_hash VARCHAR(512) COLLATE utf8mb4_bin NOT NULL,
    account_status TINYINT UNSIGNED NOT NULL DEFAULT 1,
    failed_login_count INT UNSIGNED NOT NULL DEFAULT 0,
    locked_until DATETIME(6) NULL,
    password_changed_at DATETIME(6) NULL,
    last_login_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_admin_account_principal (principal_id),
    UNIQUE KEY uk_cis_admin_account_login (login_name),
    KEY idx_cis_admin_account_status (account_status),
    CONSTRAINT fk_cis_admin_account_principal
        FOREIGN KEY (principal_id) REFERENCES cis_auth_principal (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;