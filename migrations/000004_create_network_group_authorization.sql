CREATE TABLE cis_network_group_authorization (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    directory_group_id BIGINT UNSIGNED NOT NULL,
    as_network_id BIGINT UNSIGNED NOT NULL,
    enabled TINYINT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_group_as_network (directory_group_id, as_network_id),
    KEY idx_cis_network_group_as_network (as_network_id),
    CONSTRAINT fk_cis_network_group_directory_group
        FOREIGN KEY (directory_group_id) REFERENCES cis_directory_group_ref (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT fk_cis_network_group_as_network
        FOREIGN KEY (as_network_id) REFERENCES cis_as_network (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
