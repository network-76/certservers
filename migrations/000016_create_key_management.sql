-- 密钥对象与备份副本元数据；普通业务表只保存受保护密文或硬件引用，不保存明文私钥。
CREATE TABLE IF NOT EXISTS cis_key_object (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    algorithm VARCHAR(32) NOT NULL,
    algorithm_parameters JSON NULL,
    key_usage VARCHAR(32) NOT NULL,
    protection_mode VARCHAR(16) NOT NULL,
    storage_kind VARCHAR(16) NOT NULL,
    encrypted_private_material LONGBLOB NULL,
    private_material_nonce VARBINARY(32) NULL,
    private_material_tag VARBINARY(32) NULL,
    protection_key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    hardware_key_ref VARBINARY(512) NULL,
    public_material BLOB NOT NULL,
    lifecycle_state VARCHAR(24) NOT NULL,
    owner_object_type VARCHAR(48) NULL,
    owner_object_id VARCHAR(128) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    destroyed_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_key_object_key_id (key_id),
    KEY idx_cis_key_object_owner (owner_object_type, owner_object_id),
    KEY idx_cis_key_object_state (lifecycle_state),
    CONSTRAINT chk_cis_key_object_storage CHECK (
        (storage_kind = 'SOFTWARE' AND hardware_key_ref IS NULL AND
         ((lifecycle_state = 'DESTROYED' AND encrypted_private_material IS NULL
           AND private_material_nonce IS NULL AND private_material_tag IS NULL
           AND protection_key_id IS NULL)
          OR
          (lifecycle_state <> 'DESTROYED' AND encrypted_private_material IS NOT NULL
           AND private_material_nonce IS NOT NULL AND private_material_tag IS NOT NULL
           AND protection_key_id IS NOT NULL)))
        OR
        (storage_kind = 'HARDWARE' AND encrypted_private_material IS NULL
         AND private_material_nonce IS NULL AND private_material_tag IS NULL
         AND protection_key_id IS NULL AND hardware_key_ref IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_key_backup_copy (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    backup_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    protection_mode VARCHAR(16) NOT NULL,
    storage_locator VARCHAR(512) NOT NULL,
    wrapped_data_key LONGBLOB NULL,
    content_nonce VARBINARY(32) NULL,
    content_tag VARBINARY(32) NULL,
    integrity_digest BINARY(32) NOT NULL,
    lifecycle_state VARCHAR(24) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    destroyed_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_key_backup_id (backup_id),
    KEY idx_cis_key_backup_key (key_id),
    CONSTRAINT fk_cis_key_backup_object FOREIGN KEY (key_id)
        REFERENCES cis_key_object(key_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_key_operation (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    operation_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    operation_type VARCHAR(32) NOT NULL,
    operation_state VARCHAR(24) NOT NULL,
    actor_principal_id BIGINT UNSIGNED NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    result_code VARCHAR(64) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    completed_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_key_operation_id (operation_id),
    UNIQUE KEY uk_cis_key_operation_idempotency (idempotency_key),
    KEY idx_cis_key_operation_key (key_id),
    CONSTRAINT fk_cis_key_operation_object FOREIGN KEY (key_id)
        REFERENCES cis_key_object(key_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
