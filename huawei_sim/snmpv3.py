"""SNMPv3 USM: chaves (RFC 3414), autenticação HMAC (RFC 3414 e 7860) e criptografia DES/3DES/AES (RFC 3414,
RFC 3826, draft-blumenthal-aes-usm e draft-reeder-snmpv3-usm-3desede).

A criptografia usa o pacote cryptography (já vem com o asyncssh). Sem ele, só autenticação funciona.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:                       # cryptography < 43
        TripleDES = algorithms.TripleDES
    HAVE_CRYPTO = True
except ImportError:                           # pragma: no cover - depende do ambiente
    HAVE_CRYPTO = False

# protocolo -> (hash, tamanho do msgAuthenticationParameters)
AUTH = {"md5": (hashlib.md5, 12), "sha": (hashlib.sha1, 12), "sha2-224": (hashlib.sha224, 16),
        "sha2-256": (hashlib.sha256, 24), "sha2-384": (hashlib.sha384, 32), "sha2-512": (hashlib.sha512, 48)}
PRIV_KEYLEN = {"des56": 16, "3des168": 32, "aes128": 16, "aes192": 24, "aes256": 32}

_ku_cache: dict = {}


def password_to_key(pw: bytes, h) -> bytes:
    """RFC 3414 A.2: hash de 1 MB formado pela senha repetida."""
    n = 1048576
    return h((pw * (n // len(pw) + 1))[:n]).digest()


def localize(ku: bytes, engine: bytes, h) -> bytes:
    return h(ku + engine + ku).digest()


def local_key(auth: str, pw: str, engine: bytes) -> bytes:
    key = (auth, pw, engine)
    if key not in _ku_cache:
        h = AUTH[auth][0]
        _ku_cache[key] = localize(password_to_key(pw.encode(), h), engine, h)
        if len(_ku_cache) > 256:
            _ku_cache.pop(next(iter(_ku_cache)))
    return _ku_cache[key]


def priv_key(auth: str, priv: str, pw: str, engine: bytes) -> bytes:
    """Chave de privacidade localizada (com o hash da autenticação), estendida quando o algoritmo precisa de mais
    bytes do que o hash dá."""
    h = AUTH[auth][0]
    k = local_key(auth, pw, engine)
    need = PRIV_KEYLEN[priv]
    if priv == "3des168":                     # Reeder: Kul2 = localize(P2K(Kul1))
        last = k
        while len(k) < need:
            last = localize(password_to_key(last, h), engine, h)
            k += last
    else:                                     # Blumenthal: K = K || H(K)
        while len(k) < need:
            k += h(k).digest()
    return k[:need]


def digest(auth: str, key: bytes, msg: bytes) -> bytes:
    h, n = AUTH[auth]
    return hmac.new(key, msg, h).digest()[:n]


def _cipher(priv: str, key: bytes, iv: bytes):
    if priv == "des56":
        return Cipher(TripleDES(key[:8]), modes.CBC(iv))
    if priv == "3des168":
        return Cipher(TripleDES(key[:24]), modes.CBC(iv))
    return Cipher(algorithms.AES(key), modes.CFB(iv))


def _iv(priv: str, key: bytes, boots: int, etime: int, salt: bytes) -> bytes:
    if priv in ("des56", "3des168"):
        pre = key[8:16] if priv == "des56" else key[24:32]
        return bytes(a ^ b for a, b in zip(pre, salt))
    return struct.pack(">II", boots & 0xFFFFFFFF, etime & 0xFFFFFFFF) + salt


def encrypt(priv: str, key: bytes, boots: int, etime: int, data: bytes, counter: int) -> tuple[bytes, bytes]:
    """Retorna (dados cifrados, msgPrivacyParameters)."""
    if priv in ("des56", "3des168"):
        salt = struct.pack(">II", boots & 0xFFFFFFFF, counter & 0xFFFFFFFF)
        data += b"\x00" * (-len(data) % 8)
    else:
        salt = struct.pack(">Q", counter & 0xFFFFFFFFFFFFFFFF)
    enc = _cipher(priv, key, _iv(priv, key, boots, etime, salt)).encryptor()
    return enc.update(data) + enc.finalize(), salt


def decrypt(priv: str, key: bytes, boots: int, etime: int, data: bytes, salt: bytes) -> bytes:
    if len(salt) != 8 or (priv in ("des56", "3des168") and len(data) % 8):
        raise ValueError("bad privacy parameters")
    dec = _cipher(priv, key, _iv(priv, key, boots, etime, salt)).decryptor()
    return dec.update(data) + dec.finalize()
