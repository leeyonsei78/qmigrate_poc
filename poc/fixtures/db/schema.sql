-- Synthetic legacy insurance schema (CBOM scanner fixture)
-- Column-level crypto annotations follow the legacy COMMENT convention.

CREATE TABLE policy_master (
  policy_no          VARCHAR(20) PRIMARY KEY,
  customer_name      VARCHAR(100) NOT NULL,
  customer_rrn       VARBINARY(256) COMMENT 'ENC:AES-128-CBC',
  bank_account       VARBINARY(256) COMMENT 'ENC:AES-128-CBC',
  policy_signature   VARBINARY(1024) COMMENT 'SIGN:ECDSA-P256-SHA256',
  document_digest    CHAR(40) COMMENT 'HASH:SHA-1',
  enrolled_at        TIMESTAMP NOT NULL
);

CREATE TABLE claim_history (
  claim_id           BIGINT PRIMARY KEY,
  policy_no          VARCHAR(20) NOT NULL,
  claim_amount       DECIMAL(18, 0),
  medical_note       VARBINARY(4096) COMMENT 'ENC:AES-128-CBC',
  patient_rrn        VARBINARY(512) COMMENT 'ENC-RSA:RSA-2048-OAEP',
  audit_checksum     CHAR(32) COMMENT 'HASH:MD5',
  filed_at           TIMESTAMP NOT NULL
);
