-- ============================================================================
-- Q-Migrate 현장 반입용 S3 DB 메타데이터 조회 키트 (읽기 전용 · PostgreSQL / MySQL / Oracle)
-- ============================================================================
-- 무슨 파일인가
--   Q-Migrate 4단계 중 S3 단계(DB 측 암호 자산)를 기준선으로 삼기 위한 '읽기 전용' 카탈로그 조회 모음.
--   컬럼명 패턴(enc/cipher/hash/jumin/card/pw ...)과 저장 프로시저·트리거·뷰에 남은 암호 API
--   흔적(DBMS_CRYPTO / AES_ENCRYPT / pgcrypto ...)을 찾는다.
--
-- [절대 원칙 — 반드시 읽고 실행할 것]
--   1. SELECT 전용. INSERT / UPDATE / DELETE / DDL / 함수·프로시저 생성·권한 변경 금지.
--   2. 실운영 값 샘플은 최소화·마스킹 필수:
--      - 이 파일의 활성 쿼리 중 원문 컬럼 값을 반환하는 것은 하나도 없다(카탈로그 메타데이터만).
--        길이 분포 같은 것은 집계(COUNT/MIN/MAX)만 쓰는 템플릿으로 주석 처리해 두었다.
--      - 불가피하게 샘플이 필요하면 반드시 마스킹(예: left(col,4) || '***', left 2자 외 '*' )을 적용하고,
--        결과 파일은 고객 승인 없이 사내망 밖으로 반출하지 않는다. 실운영 평문·개인정보 원문 저장 금지.
--   3. 읽기 전용 계정(예: ro_user)으로 접속하고, 세션도 READ ONLY로 시작한다(아래 각 섹션 첫 문장).
--   4. 조회 결과(스키마·테이블·컬럼명)도 고객 자산이다. 고객 승인 범위·보관 기간을 지킨다.
--
-- [사용법] 한 파일에 세 엔진이 들어 있으므로 엔진별 섹션만 awk로 뽑아 실행한다.
--   PostgreSQL:
--     awk '/^-- @engine:postgresql/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
--       | psql "postgresql://ro_user@db-host:5432/dbname?sslmode=require" -v ON_ERROR_STOP=1 -o s3_pg.txt
--   MySQL:
--     awk '/^-- @engine:mysql/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
--       | mysql -h db-host -u ro_user -p --database dbname --table > s3_mysql.txt
--   Oracle:
--     awk '/^-- @engine:oracle/{f=1;next} /^-- @engine:/{f=0} f' s3_db_meta_scan.sql \
--       | sqlplus -S ro_user@//db-host:1521/SERVICE_NAME
--   (Windows PowerShell에서 awk가 없으면 WSL·Git Bash에서 실행하거나 해당 섹션을 직접 복사해 실행한다.)
--
-- [결과 해석] 자동 판정이 아니다. 여기서 나온 후보는 scan_crypto_cli.py --path의 S1·S2 결과,
--   --value 판정(VALUE_CHECK)과 교차 매핑해 '암호 알고리즘·모드·키 관리'를 사람이 확정한다.
--   모든 결과는 needs_human_review=true 초안이다.
-- ============================================================================


-- @engine:postgresql
-- PostgreSQL 13+ — 읽기 전용 세션으로 시작
SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;
SET statement_timeout = '60s';

-- P1) 암호·민감 컬럼 후보(컬럼명·주석 패턴)
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       a.attname AS column_name,
       format_type(a.atttypid, a.atttypmod) AS data_type,
       col_description(c.oid, a.attnum) AS column_comment
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p', 'v', 'm')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND (a.attname ~* '(enc$|_enc|cipher|crypt|hash|digest|salt|secret|token|jumin|rrn|sjumin|ssn|card|acct|account|cntt|pw|passwd|pwd|pass$)'
       OR COALESCE(col_description(c.oid, a.attnum), '') ~* '(암호|encrypt|cipher|mask|가명)')
ORDER BY 1, 2, 3;

-- P2) pgcrypto 확장 설치 여부와 버전
SELECT e.extname, e.extversion, n.nspname AS schema_name
FROM pg_extension e
JOIN pg_namespace n ON n.oid = e.extnamespace
WHERE e.extname ILIKE '%crypto%'
ORDER BY 1;

-- P3) 사용자 스키마 함수 중 암호 API 호출 흔적(함수명 또는 SQL/PLpgSQL 본문 — 코드이며 데이터 아님)
SELECT n.nspname AS schema_name,
       p.proname AS function_name,
       l.lanname AS language,
       pg_get_function_identity_arguments(p.oid) AS arguments
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_language l ON l.oid = p.prolang
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND (p.proname ~* '(pgp_|encrypt|decrypt|digest|hmac|aes|crypt)'
       OR (l.lanname IN ('sql', 'plpgsql')
           AND p.prosrc ~* '(pgp_sym_encrypt|pgp_pub_encrypt|pgp_sym_decrypt|pgp_pub_decrypt|pg_catalog\.digest|pg_catalog\.hmac|encrypt\(|decrypt\()'))
ORDER BY 1, 2;

-- P4) 뷰 정의에 pgcrypto 암호 함수가 들어간 것
SELECT schemaname AS schema_name, viewname AS view_name
FROM pg_views
WHERE definition ~* '(pgp_sym_encrypt|pgp_pub_encrypt|pgp_sym_decrypt|pgp_pub_decrypt)'
ORDER BY 1, 2;

-- P5) 기본값·주석에 암호화 표현이 있는 컬럼
SELECT n.nspname AS schema_name,
       c.relname AS table_name,
       a.attname AS column_name,
       pg_get_expr(d.adbin, d.adrelid) AS default_expression
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND (COALESCE(pg_get_expr(d.adbin, d.adrelid), '') ~* '(encrypt|pgp_|digest|encode\(|decode\()'
       OR COALESCE(col_description(c.oid, a.attnum), '') ~* '(암호|encrypt|cipher|mask|가명)')
ORDER BY 1, 2, 3;

-- P6) 설치 가능한 암호·TDE 관련 확장 목록(메타데이터)
SELECT name, default_version, installed_version, comment
FROM pg_available_extensions
WHERE name ILIKE '%crypt%' OR name ILIKE '%tde%' OR name ILIKE '%pqc%' OR name ILIKE '%ssl%'
ORDER BY name;

-- P7) 길이 분포 집계 템플릿 — 값은 조회하지 않는다(주석 해제 후 <...>만 치환).
--   * 16바이트 배수 비율이 높으면 16B 블록 암호(AES/ARIA/SEED) 암호문 힌트 — 단독 판정 아님.
--   * 컬럼 길이·타입(S1 코드의 호출부)과 함께 봐야 알고리즘을 좁힐 수 있다.
-- SELECT count(*) AS total_rows,
--        min(length(<column>::text)) AS min_len,
--        max(length(<column>::text)) AS max_len,
--        count(*) FILTER (WHERE length(<column>::text) % 16 = 0) AS len_mult_16,
--        count(*) FILTER (WHERE <column> IS NULL) AS nulls
-- FROM <schema>.<table>;


-- @engine:mysql
-- MySQL 8.0+ — 읽기 전용 세션으로 시작
SET SESSION TRANSACTION READ ONLY;
SET SESSION max_execution_time = 60000;

-- M1) 암호·민감 컬럼 후보(컬럼명·주석 패턴)
SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, COLUMN_COMMENT
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
  AND (COLUMN_NAME REGEXP '(enc$|_enc|cipher|crypt|hash|digest|salt|secret|token|jumin|rrn|ssn|card|acct|account|cntt|pw|passwd|pwd)'
       OR COLUMN_COMMENT REGEXP '(암호|encrypt|cipher|mask|가명)')
ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION;

-- M2) 버전·기본 블록 암호화 모드·TLS 설정 메타데이터
--   참고: block_encryption_mode 기본값은 aes-128-ecb (MySQL 8.0) — AES_ENCRYPT() 호출부를 사람이 확인.
SELECT @@version AS version,
       @@block_encryption_mode AS block_encryption_mode,
       @@have_ssl AS have_ssl,
       @@tls_version AS tls_version;

-- M3) 저장 프로시저·함수 본문에 암호 API 흔적(본문은 코드이며 데이터 아님)
SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, SECURITY_TYPE, DEFINER
FROM information_schema.ROUTINES
WHERE ROUTINE_SCHEMA NOT IN ('mysql', 'sys')
  AND ROUTINE_DEFINITION REGEXP '(AES_ENCRYPT|AES_DECRYPT|DES_ENCRYPT|DES_DECRYPT|ENCODE|DECODE|SHA1|SHA2|MD5|RANDOM_BYTES|ENCRYPT|COMPRESS)'
ORDER BY 1, 2;

-- M4) 트리거에 암호 API 흔적
SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION
FROM information_schema.TRIGGERS
WHERE ACTION_STATEMENT REGEXP '(AES_ENCRYPT|AES_DECRYPT|DES_ENCRYPT|DES_DECRYPT|SHA1|SHA2|MD5|RANDOM_BYTES)'
ORDER BY 1, 2;

-- M5) 이벤트 스케줄러 작업에 암호 API 흔적
SELECT EVENT_SCHEMA, EVENT_NAME, STATUS
FROM information_schema.EVENTS
WHERE EVENT_DEFINITION REGEXP '(AES_ENCRYPT|AES_DECRYPT|DES_ENCRYPT|DES_DECRYPT|SHA1|SHA2|MD5)'
ORDER BY 1, 2;

-- M6) TDE(테이블스페이스 암호화) 테이블스페이스
SELECT NAME, ENCRYPTION
FROM information_schema.INNODB_TABLESPACES
WHERE ENCRYPTION = 'Y'
ORDER BY NAME;

-- M7) 키링·SSL/TLS 플러그인·컴포넌트(설치돼 있으면)
SELECT PLUGIN_NAME, PLUGIN_STATUS, PLUGIN_TYPE
FROM information_schema.PLUGINS
WHERE PLUGIN_NAME LIKE '%keyring%' OR PLUGIN_NAME LIKE '%openssl%'
   OR PLUGIN_NAME LIKE '%ssl%' OR PLUGIN_NAME LIKE '%tls%'
ORDER BY PLUGIN_NAME;
-- MySQL 컴포넌트(키링 등) — SELECT 권한이 없으면 건너뛴다.
-- SELECT COMPONENT_URN, COMPONENT_GROUP_ID FROM mysql.component ORDER BY COMPONENT_URN;

-- M8) 길이 분포 집계 템플릿 — 값은 조회하지 않는다(주석 해제 후 <...>만 치환).
-- SELECT COUNT(*) AS total_rows,
--        MIN(CHAR_LENGTH(`<column>`)) AS min_len,
--        MAX(CHAR_LENGTH(`<column>`)) AS max_len,
--        SUM(CHAR_LENGTH(`<column>`) % 16 = 0) AS len_mult_16,
--        SUM(`<column>` IS NULL) AS nulls
-- FROM `<schema>`.`<table>`;


-- @engine:oracle
-- Oracle 12c+ — 읽기 전용 트랜잭션으로 시작
SET TRANSACTION READ ONLY;

-- O1) 암호·민감 컬럼 후보(컬럼명 패턴)
SELECT OWNER, TABLE_NAME, COLUMN_NAME, DATA_TYPE, DATA_LENGTH, DATA_PRECISION, NULLABLE
FROM ALL_TAB_COLUMNS
WHERE OWNER NOT IN ('SYS', 'SYSTEM', 'OUTLN', 'XDB', 'WMSYS', 'CTXSYS', 'MDSYS', 'ORDSYS', 'DBSNMP',
                    'AUDSYS', 'OJVMSYS', 'GSMADMIN_INTERNAL', 'APPQOSSYS', 'DVSYS', 'LBACSYS')
  AND REGEXP_LIKE(COLUMN_NAME,
                  '(ENC$|_ENC|CIPHER|CRYPT|HASH|DIGEST|SALT|SECRET|TOKEN|JUMIN|RRN|SSN|CARD|ACCT|ACCOUNT|CNTT|PW|PASSWD|PWD)')
ORDER BY OWNER, TABLE_NAME, COLUMN_ID;

-- O2) DBMS_CRYPTO / DBMS_OBFUSCATION_TOOLKIT 에 의존하는 객체
SELECT OWNER, NAME, TYPE, REFERENCED_OWNER, REFERENCED_NAME
FROM ALL_DEPENDENCIES
WHERE REFERENCED_NAME IN ('DBMS_CRYPTO', 'DBMS_OBFUSCATION_TOOLKIT')
ORDER BY OWNER, NAME, REFERENCED_NAME;

-- O3) 소스(프로시저·함수·패키지·트리거·뷰)에 남은 암호 API 호출 흔적 — 코드이며 데이터 아님
SELECT OWNER, NAME, TYPE, LINE, SUBSTR(TEXT, 1, 200) AS TEXT_SNIPPET
FROM ALL_SOURCE
WHERE TYPE IN ('PROCEDURE', 'FUNCTION', 'PACKAGE', 'PACKAGE BODY', 'TRIGGER', 'TYPE', 'TYPE BODY', 'VIEW')
  AND (UPPER(TEXT) LIKE '%DBMS_CRYPTO%'
       OR UPPER(TEXT) LIKE '%DBMS_OBFUSCATION%'
       OR UPPER(TEXT) LIKE '%JAVAX.CRYPTO%'
       OR UPPER(TEXT) LIKE '%AES_ENCRYPT%'
       OR UPPER(TEXT) LIKE '%ENCRYPTBYPASSPHRASE%'
       OR UPPER(TEXT) LIKE '%MD5%'
       OR UPPER(TEXT) LIKE '%SHA1%'
       OR UPPER(TEXT) LIKE '%SHA-1%')
ORDER BY OWNER, NAME, LINE;

-- O4) TDE 지갑·암호화 테이블스페이스(권한이 없으면 이 두 쿼리는 건너뛴다)
SELECT * FROM V$ENCRYPTION_WALLET;
SELECT * FROM V$ENCRYPTED_TABLESPACES;
-- Oracle 19c+ 키 목록(선택): -- SELECT * FROM V$ENCRYPTION_KEYS;

-- O5) 컬럼 단위 TDE(ENCRYPT 절) 여부 — DDL 메타데이터(코드)로 확인하는 선택 템플릿(주석 처리)
--   * 테이블 DDL에 'ENCRYPT' 절이 있으면 TDE 컬럼 암호화. 전 테이블 일괄 조회는 부하가 크므로
--     O1·O2 후보 테이블에만 실행한다.
-- SELECT DBMS_METADATA.GET_DDL('TABLE', '<TABLE_NAME>', '<OWNER>') FROM DUAL;

-- O6) 길이 분포 집계 템플릿 — 값은 조회하지 않는다(주석 해제 후 <...>만 치환).
-- SELECT COUNT(*) AS total_rows,
--        MIN(LENGTH(<column>)) AS min_len,
--        MAX(LENGTH(<column>)) AS max_len,
--        SUM(CASE WHEN MOD(LENGTH(<column>), 16) = 0 THEN 1 ELSE 0 END) AS len_mult_16,
--        SUM(CASE WHEN <column> IS NULL THEN 1 ELSE 0 END) AS nulls
-- FROM <owner>.<table>;

-- ============================================================================
-- [결과 정리 규칙]
--   - 결과 파일(s3_pg.txt 등)에는 스키마·컬럼 이름만 담는다. 값 샘플은 담지 않는다.
--   - 후보 목록은 scan_crypto_cli.py의 CBOM 초안(components[].properties qmigrate:layer=S1/S2/VALUE_CHECK)과
--     같은 표에 옮겨, 각 행을 '확정 / 수정 필요 / 제외'로 사람이 검수한다.
--   - 모든 행의 reviewStatus는 검수 전 'unreviewed', needsHumanReview=true로 시작한다.
-- ============================================================================
