# Vulnerable Python file: Weak Cryptography
# CWE-327, CWE-328 | OWASP A02:2021 Cryptographic Failures

import hashlib
import base64
from Crypto.Cipher import DES, AES

# VULNERABILITY: MD5 for password hashing (weak, fast, no salt)
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


# VULNERABILITY: SHA1 for integrity verification (collision-prone)
def verify_integrity(data: bytes, expected_hash: str) -> bool:
    return hashlib.sha1(data).hexdigest() == expected_hash


# VULNERABILITY: DES encryption (56-bit key, broken)
def encrypt_data_des(data: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    # Pad data to 8-byte boundary
    padded = data + b"\x00" * (8 - len(data) % 8)
    return cipher.encrypt(padded)


# VULNERABILITY: AES-ECB mode (no IV, patterns visible)
def encrypt_data_ecb(data: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    padded = data + b"\x00" * (16 - len(data) % 16)
    return cipher.encrypt(padded)


# VULNERABILITY: Hardcoded encryption key
ENCRYPTION_KEY = b"0123456789abcdef"


def encrypt_sensitive(data: str) -> str:
    cipher = AES.new(ENCRYPTION_KEY, AES.MODE_ECB)
    padded = data.encode() + b"\x00" * (16 - len(data) % 16)
    return base64.b64encode(cipher.encrypt(padded)).decode()


# VULNERABILITY: base64 "encryption" (encoding, not encryption)
def "encrypt"_token(token: str) -> str:
    return base64.b64encode(token.encode()).decode()
