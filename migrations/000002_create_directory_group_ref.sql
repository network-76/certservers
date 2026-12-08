CREATE TABLE cis_directory_group_ref (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    source_id BIGINT UNSIGNED NOT NULL,
    external_object_id VARCHAR(255) NOT NULL,
    group_kind TINYINT UNSIGNED NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    distinguished_name VARCHAR(1024) NULL,
    sync_state TINYINT UNSIGNED NOT NULL DEFAULT 1,
    is_active TINYINT UNSIGNED NOT NULL DEFAULT 1,
    last_synced_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_directory_group_external (source_id, group_kind, external_object_id),
    KEY idx_cis_directory_group_name (source_id, group_kind, display_name),
    CONSTRAINT fk_cis_directory_group_source
        FOREIGN KEY (source_id) REFERENCES cis_directory_source (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
