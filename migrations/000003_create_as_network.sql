CREATE TABLE cis_as_network (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    network_code VARCHAR(64) NOT NULL,
    network_name VARCHAR(128) NOT NULL,
    description VARCHAR(512) NULL,
    enabled TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_as_network_code (network_code),
    KEY idx_cis_as_network_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
