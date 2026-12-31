-- 합성 예제 DDL — 데모용
CREATE TABLE customer_secret (
  customer_id NUMBER PRIMARY KEY,
  jumin_enc   RAW(256),
  card_cipher VARCHAR2(512)
);
-- 오라클 저장 프로시저 일부(합성)
CREATE OR REPLACE PROCEDURE enc_card(p IN VARCHAR2) IS
BEGIN
  INSERT INTO customer_secret(card_cipher) VALUES (DBMS_CRYPTO.ENCRYPT(UTL_I18N.STRING_TO_RAW(p, 'AL32UTF8'), DBMS_CRYPTO.ENCRYPT_AES256 + DBMS_CRYPTO.CHAIN_CBC));
END;
