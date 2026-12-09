-- 签发实例、不可变签发配置版本和 X.509 证书基础实体。
-- 私钥只引用 cis_key_object；证书 DER 为公开证书材料，不保存私钥或 CSR 私钥。
CREATE TABLE IF NOT EXISTS cis_issuer_instance (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    issuer_instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    instance_name VARCHAR(128) NOT NULL,
    instance_type VARCHAR(16) NOT NULL,
    lifecycle_state VARCHAR(24) NOT NULL,
    parent_issuer_instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    signing_key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    issuer_certificate_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_issuer_instance_id (issuer_instance_id),
    UNIQUE KEY uk_cis_issuer_instance_certificate (issuer_certificate_id),
    KEY idx_cis_issuer_instance_parent (parent_issuer_instance_id),
    KEY idx_cis_issuer_instance_state (lifecycle_state),
    CONSTRAINT fk_cis_issuer_instance_parent FOREIGN KEY (parent_issuer_instance_id)
        REFERENCES cis_issuer_instance(issuer_instance_id) ON DELETE RESTRICT,
    CONSTRAINT fk_cis_issuer_instance_key FOREIGN KEY (signing_key_id)
        REFERENCES cis_key_object(key_id) ON DELETE RESTRICT,
    CONSTRAINT chk_cis_issuer_instance_type CHECK (
        instance_type IN ('ROOT', 'INTERMEDIATE')
    ),
    CONSTRAINT chk_cis_issuer_instance_state CHECK (
        lifecycle_state IN ('DRAFT', 'KEY_READY', 'ACTIVE', 'SUSPENDED', 'RETIRED')
    ),
    CONSTRAINT chk_cis_issuer_instance_parent CHECK (
        (instance_type = 'ROOT' AND parent_issuer_instance_id IS NULL) OR
        (instance_type = 'INTERMEDIATE' AND parent_issuer_instance_id IS NOT NULL)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_issuer_profile (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    issuer_profile_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    profile_name VARCHAR(128) NOT NULL,
    lifecycle_state VARCHAR(16) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_issuer_profile_id (issuer_profile_id),
    UNIQUE KEY uk_cis_issuer_profile_name (profile_name),
    CONSTRAINT chk_cis_issuer_profile_state CHECK (
        lifecycle_state IN ('DRAFT', 'ACTIVE', 'DISABLED')
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_issuer_profile_version (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    issuer_profile_version_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    issuer_profile_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    version_no INT UNSIGNED NOT NULL,
    lifecycle_state VARCHAR(16) NOT NULL,
    signature_algorithm VARCHAR(32) NOT NULL,
    default_validity_seconds BIGINT UNSIGNED NOT NULL,
    max_validity_seconds BIGINT UNSIGNED NOT NULL,
    key_usage_mask INT UNSIGNED NOT NULL,
    extended_key_usage_mask INT UNSIGNED NOT NULL,
    serial_number_strategy VARCHAR(24) NOT NULL,
    subject_policy_json LONGTEXT NOT NULL,
    san_policy_json LONGTEXT NOT NULL,
    crl_distribution_point_url VARCHAR(512) NULL,
    ocsp_responder_url VARCHAR(512) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    published_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_issuer_profile_version_id (issuer_profile_version_id),
    UNIQUE KEY uk_cis_issuer_profile_version_number (issuer_profile_id, version_no),
    CONSTRAINT fk_cis_issuer_profile_version_profile FOREIGN KEY (issuer_profile_id)
        REFERENCES cis_issuer_profile(issuer_profile_id) ON DELETE RESTRICT,
    CONSTRAINT chk_cis_issuer_profile_version_state CHECK (
        lifecycle_state IN ('DRAFT', 'PUBLISHED', 'RETIRED')
    ),
    CONSTRAINT chk_cis_issuer_profile_version_algorithm CHECK (
        signature_algorithm IN ('SM2_WITH_SM3')
    ),
    CONSTRAINT chk_cis_issuer_profile_version_validity CHECK (
        default_validity_seconds > 0 AND
        max_validity_seconds >= default_validity_seconds
    ),
    CONSTRAINT chk_cis_issuer_profile_version_serial CHECK (
        serial_number_strategy = 'RANDOM_159'
    ),
    CONSTRAINT chk_cis_issuer_profile_version_subject_json CHECK (
        JSON_VALID(subject_policy_json)
    ),
    CONSTRAINT chk_cis_issuer_profile_version_san_json CHECK (
        JSON_VALID(san_policy_json)
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_issuer_profile_key_binding (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    issuer_profile_version_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    issuer_instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    issuer_key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_issuer_profile_key_binding_version (issuer_profile_version_id),
    CONSTRAINT fk_cis_issuer_profile_key_binding_version
        FOREIGN KEY (issuer_profile_version_id)
        REFERENCES cis_issuer_profile_version(issuer_profile_version_id) ON DELETE RESTRICT,
    CONSTRAINT fk_cis_issuer_profile_key_binding_instance
        FOREIGN KEY (issuer_instance_id)
        REFERENCES cis_issuer_instance(issuer_instance_id) ON DELETE RESTRICT,
    CONSTRAINT fk_cis_issuer_profile_key_binding_key
        FOREIGN KEY (issuer_key_id)
        REFERENCES cis_key_object(key_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cis_certificate (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    certificate_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    certificate_kind VARCHAR(32) NOT NULL,
    issuer_instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    serial_number VARBINARY(20) NOT NULL,
    subject_dn_der BLOB NOT NULL,
    issuer_dn_der BLOB NOT NULL,
    not_before DATETIME(6) NOT NULL,
    not_after DATETIME(6) NOT NULL,
    signature_algorithm VARCHAR(32) NOT NULL,
    public_key_algorithm VARCHAR(32) NOT NULL,
    subject_key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
    signing_key_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    public_key_fingerprint BINARY(32) NOT NULL,
    certificate_fingerprint BINARY(32) NOT NULL,
    certificate_der LONGBLOB NOT NULL,
    lifecycle_state VARCHAR(24) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    UNIQUE KEY uk_cis_certificate_id (certificate_id),
    UNIQUE KEY uk_cis_certificate_issuer_serial (issuer_instance_id, serial_number),
    UNIQUE KEY uk_cis_certificate_fingerprint (certificate_fingerprint),
    KEY idx_cis_certificate_subject_key (subject_key_id),
    KEY idx_cis_certificate_signing_key (signing_key_id),
    KEY idx_cis_certificate_validity (not_before, not_after),
    CONSTRAINT fk_cis_certificate_issuer FOREIGN KEY (issuer_instance_id)
        REFERENCES cis_issuer_instance(issuer_instance_id) ON DELETE RESTRICT,
    CONSTRAINT fk_cis_certificate_subject_key FOREIGN KEY (subject_key_id)
        REFERENCES cis_key_object(key_id) ON DELETE RESTRICT,
    CONSTRAINT fk_cis_certificate_signing_key FOREIGN KEY (signing_key_id)
        REFERENCES cis_key_object(key_id) ON DELETE RESTRICT,
    CONSTRAINT chk_cis_certificate_kind CHECK (
        certificate_kind IN (
            'ISSUER_ROOT', 'ISSUER_INTERMEDIATE', 'BUSINESS',
            'SELF_SIGNED', 'PLATFORM_SYSTEM'
        )
    ),
    CONSTRAINT chk_cis_certificate_algorithm CHECK (
        signature_algorithm = 'SM2_WITH_SM3' AND public_key_algorithm = 'SM2'
    ),
    CONSTRAINT chk_cis_certificate_state CHECK (
        lifecycle_state IN ('ACTIVE', 'REVOKED', 'EXPIRED', 'SUPERSEDED', 'INVALID')
    ),
    CONSTRAINT chk_cis_certificate_validity CHECK (not_after > not_before),
    CONSTRAINT chk_cis_certificate_serial CHECK (
        OCTET_LENGTH(serial_number) BETWEEN 1 AND 20
    ),
    CONSTRAINT chk_cis_certificate_der CHECK (OCTET_LENGTH(certificate_der) > 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE cis_issuer_instance
    ADD CONSTRAINT fk_cis_issuer_instance_certificate
    FOREIGN KEY (issuer_certificate_id)
    REFERENCES cis_certificate(certificate_id) ON DELETE RESTRICT;
