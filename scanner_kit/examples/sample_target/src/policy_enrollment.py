# 합성 예제 코드(실제 운영 코드 아님) — 데모용
import hashlib
import secrets

def legacy_checksum(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()

def hash_password(pw: str) -> str:
    return hashlib.pbkdf2_hmac("sha1", pw.encode(), secrets.token_bytes(16), 10000).hex()

def issue_token() -> str:
    # JWT 서명 알고리즘 설정 예시(합성)
    header = {"alg": "RS256", "typ": "JWT"}
    return str(header)
