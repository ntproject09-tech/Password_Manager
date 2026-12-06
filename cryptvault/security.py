"""Cryptography helpers: salted password hashing, key derivation, AES-256-GCM."""

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import PBKDF2_ITERATIONS


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def derive_vault_key(password, kdf_salt):
    """Separate salt + scrypt -> 256-bit AES key (independent from the login hash)."""
    return hashlib.scrypt(password.encode(), salt=kdf_salt, n=2 ** 14, r=8, p=1, dklen=32)


def aes_encrypt(key, plaintext, aad=b""):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), aad)
    return base64.b64encode(nonce + ct).decode()


def aes_decrypt(key, token, aad=b""):
    raw = base64.b64decode(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode()
