"""Generadores del formato antiguo (v1/v2) copiados de MailCrypt v2, solo para probar la compatibilidad."""

import base64
import json
import os
import zlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

BEGIN = "-----BEGIN MAILCRYPT MESSAGE-----"
END = "-----END MAILCRYPT MESSAGE-----"


def _key(password: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, iterations).derive(password.encode("utf-8"))


def _armor(envelope: dict) -> str:
    raw = json.dumps(envelope, separators=(",", ":")).encode()
    b64 = base64.b64encode(raw).decode()
    return BEGIN + "\n" + "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64)) + "\n" + END


def text_block(plaintext: str, password: str, version: int = 2, iterations: int = 310_000) -> str:
    salt, nonce = os.urandom(16), os.urandom(12)
    aad = b"MailCrypt-v1-AES256GCM" if version == 1 else b"MailCrypt-v2-TEXT-AES256GCM"
    ct = AESGCM(_key(password, salt, iterations)).encrypt(nonce, plaintext.encode(), aad)
    env = {
        "v": version,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": iterations,
        "alg": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ct": base64.b64encode(ct).decode(),
    }
    if version == 2:
        env["type"] = "text"
    return _armor(env)


def file_container(data: bytes, password: str, name: str, compress: bool = True, iterations: int = 310_000) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {
        "v": 2,
        "type": "file",
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iter": iterations,
        "compressed": compress,
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
    }
    hb = json.dumps(header, separators=(",", ":")).encode()
    payload = zlib.compress(data) if compress else data
    nb = name.encode("utf-8")
    inner = len(nb).to_bytes(2, "big") + nb + payload
    ct = AESGCM(_key(password, salt, iterations)).encrypt(nonce, inner, b"MailCrypt-v2-FILE-AES256GCM:" + hb)
    return b"MCRYPT2\x00" + len(hb).to_bytes(2, "big") + hb + ct
