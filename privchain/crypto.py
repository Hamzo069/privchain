"""Crypto engine. The ONLY module that touches cryptographic primitives.

All algorithms come from the audited `cryptography` package (OpenSSL backend).
Every stored artefact names its algorithm ("alg" fields), so new algorithms can be added
here and old data stays readable. No self-made cryptography.

  hashing      SHA-256
  signatures   Ed25519
  KDF          Argon2id (RFC 9106)
  encryption   AES-256-GCM (authenticated)
  randomness   OS CSPRNG via `secrets`
  derivation   SLIP-0010 (Ed25519, hardened only) from a BIP-39 seed
"""
import hashlib
import hmac
import secrets

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# RFC 9106 §4, second recommended option: t=3, 64 MiB, p=4.
DEFAULT_KDF = {"t": 3, "m": 65536, "p": 4}
# Upper bounds when opening data we did not create (e.g. an encrypted payload from the chain),
# so a crafted box cannot make us allocate unbounded memory.
_KDF_LIMITS = {"t": (1, 10), "m": (8, 1 << 20), "p": (1, 16)}
# Hard memory cap for every decryption (256 MiB); own wallet files use DEFAULT_KDF (64 MiB).
MAX_DECRYPT_KIB = 262144


class CryptoError(Exception):
    pass


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


class SigningKey:
    """Ed25519 private key. repr/str never reveal key material (log safety)."""
    __slots__ = ("_k",)

    def __init__(self, raw: bytes | None = None):
        self._k = Ed25519PrivateKey.from_private_bytes(raw) if raw else Ed25519PrivateKey.generate()

    @property
    def public_hex(self) -> str:
        return self._k.public_key().public_bytes_raw().hex()

    def sign(self, msg: bytes) -> str:
        return self._k.sign(msg).hex()

    def raw(self) -> bytes:
        return self._k.private_bytes_raw()

    def __repr__(self):
        return f"SigningKey(pub={self.public_hex[:12]}…, priv=<redacted>)"

    __str__ = __repr__


def derive_node(seed: bytes | None, path: tuple[int, ...], parent: tuple[bytes, bytes] | None = None
                ) -> tuple[bytes, bytes]:
    """SLIP-0010 Ed25519 derivation -> (private key, chain code), from the seed or from a stored parent node.
    Ed25519 only supports hardened children, so every index is hardened."""
    if parent is None:
        i = hmac.new(b"ed25519 seed", seed, hashlib.sha512).digest()
        parent = i[:32], i[32:]
    key, chain = parent
    for index in path:
        i = hmac.new(chain, b"\x00" + key + (index | 0x80000000).to_bytes(4, "big"), hashlib.sha512).digest()
        key, chain = i[:32], i[32:]
    return key, chain


def derive_key(seed: bytes, path: tuple[int, ...]) -> SigningKey:
    return SigningKey(derive_node(seed, path)[0])


def verify(pub_hex: str, sig_hex: str, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def check_kdf_params(kdf: dict) -> None:
    if kdf.get("alg", "argon2id") != "argon2id":
        raise CryptoError("Nicht unterstützte KDF.")
    for name, (lo, hi) in _KDF_LIMITS.items():
        v = kdf.get(name)
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise CryptoError(f"KDF-Parameter {name} außerhalb des erlaubten Bereichs.")
    if kdf["m"] < 8 * kdf["p"]:
        raise CryptoError("KDF-Speicher zu klein für die Anzahl der Lanes.")


def _derive(password: str, salt: bytes, kdf: dict) -> bytes:
    check_kdf_params(kdf)
    return Argon2id(salt=salt, length=32, iterations=kdf["t"], lanes=kdf["p"],
                    memory_cost=kdf["m"]).derive(password.encode("utf-8"))


def seal(password: str, plaintext: bytes, aad: bytes = b"", kdf: dict | None = None) -> dict:
    """Password-based authenticated encryption: Argon2id -> AES-256-GCM."""
    if not password:
        raise CryptoError("Passwort ist leer.")
    kdf = dict(kdf or DEFAULT_KDF)
    salt, nonce = random_bytes(16), random_bytes(12)
    ct = AESGCM(_derive(password, salt, kdf)).encrypt(nonce, plaintext, aad)
    return {"kdf": {"alg": "argon2id", "salt": salt.hex(), "t": kdf["t"], "m": kdf["m"], "p": kdf["p"]},
            "cipher": {"alg": "aes-256-gcm", "nonce": nonce.hex(), "ct": ct.hex()}}


def open_sealed(password: str, box: dict, aad: bytes = b"", strict: bool = False) -> bytes:
    """strict=True (data from the chain): only DEFAULT_KDF is accepted, checked before Argon2id runs."""
    try:
        kdf, c = box["kdf"], box["cipher"]
        if c["alg"] != "aes-256-gcm":
            raise CryptoError("Nicht unterstütztes Verschlüsselungsverfahren.")
        check_kdf_params(kdf)
        if kdf["m"] > MAX_DECRYPT_KIB:
            raise CryptoError("KDF-Speicherbedarf über 256 MiB – aus Sicherheitsgründen nicht entschlüsselt.")
        if strict and {k: kdf[k] for k in DEFAULT_KDF} != DEFAULT_KDF:
            raise CryptoError("Ungewöhnliche Verschlüsselungsparameter – aus Sicherheitsgründen nicht entschlüsselt.")
        key = _derive(password, bytes.fromhex(kdf["salt"]), kdf)
        return AESGCM(key).decrypt(bytes.fromhex(c["nonce"]), bytes.fromhex(c["ct"]), aad)
    except InvalidTag:
        raise CryptoError("Falsches Passwort oder beschädigte Daten.") from None
    except (KeyError, TypeError, ValueError) as e:
        raise CryptoError(f"Fehlerhafte verschlüsselte Daten: {e}") from None
