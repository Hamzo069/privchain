"""Transactions.

A transaction is a plain dict (JSON-compatible, canonically serialized):

  version, type, timestamp (unix seconds), nonce (random 128 bit), sender (Ed25519 pubkey hex),
  payload (type-specific), signature, id

  id        = SHA-256( "privchain/tx/v1" || canonical(body) )   body = everything except id/signature
  signature = Ed25519 over the same bytes

The id does not cover the signature, so signature malleability cannot change a tx id.
New transaction types are added with @register_type – the core does not change.
"""
import time

from . import crypto
from .serialize import SerializationError, canonical

TX_VERSION = 1
MAX_TX_BYTES = 16 * 1024
MAX_TEXT = 4096
DOMAIN = b"privchain/tx/v1"
BODY_FIELDS = ("version", "type", "timestamp", "nonce", "sender", "payload")
ALL_FIELDS = set(BODY_FIELDS) | {"signature", "id"}
PAYLOAD_AAD = b"privchain/tx-payload/v1"

_TYPES: dict = {}


class TxError(ValueError):
    pass


def register_type(name: str):
    """Decorator: register a payload validator for a transaction type (extension point)."""
    def deco(fn):
        if name in _TYPES:
            raise ValueError(f"tx type {name!r} already registered")
        _TYPES[name] = fn
        return fn
    return deco


def registered_types() -> list[str]:
    return sorted(_TYPES)


def _is_hex(v, length: int) -> bool:
    if not isinstance(v, str) or len(v) != length:
        return False
    try:
        bytes.fromhex(v)
        return True
    except ValueError:
        return False


@register_type("data")
def _validate_data(payload):
    """Free data: either {"text": str} or {"sealed": <Argon2id+AES-GCM box>}."""
    if not isinstance(payload, dict):
        raise TxError("payload muss ein Objekt sein.")
    if set(payload) == {"text"}:
        t = payload["text"]
        if not isinstance(t, str) or not 0 < len(t) <= MAX_TEXT:
            raise TxError(f"Text muss 1 bis {MAX_TEXT} Zeichen lang sein.")
        return
    if set(payload) == {"sealed"}:
        box = payload["sealed"]
        try:
            kdf, c = box["kdf"], box["cipher"]
            if set(box) != {"kdf", "cipher"} or set(kdf) != {"alg", "salt", "t", "m", "p"} \
                    or set(c) != {"alg", "nonce", "ct"}:
                raise TxError("Unerwartete Felder im verschlüsselten Inhalt.")
            crypto.check_kdf_params(kdf)
        except (TypeError, KeyError, crypto.CryptoError) as e:
            raise TxError(f"Ungültiger verschlüsselter Inhalt: {e}") from None
        if c["alg"] != "aes-256-gcm" or not _is_hex(kdf["salt"], 32) or not _is_hex(c["nonce"], 24) \
                or not isinstance(c["ct"], str) or not _is_hex(c["ct"], len(c["ct"])) or len(c["ct"]) < 32:
            raise TxError("Ungültige Kodierung des verschlüsselten Inhalts.")
        return
    raise TxError('data-payload muss {"text": ...} oder {"sealed": ...} sein.')


@register_type("notary")
def _validate_notary(payload):
    """Proof of existence: only the SHA-256 of a file – no name, size or content (privacy)."""
    if not isinstance(payload, dict) or set(payload) != {"sha256"}:
        raise TxError('notary-payload muss {"sha256": <64 Hex-Zeichen>} sein.')
    h = payload["sha256"]
    if not _is_hex(h, 64) or h != h.lower():
        raise TxError("sha256 muss aus 64 kleingeschriebenen Hex-Zeichen bestehen.")


def address(pub_hex: str) -> str:
    """Display address derived from a public key. Contains no personal data."""
    return "pc1" + crypto.sha256(bytes.fromhex(pub_hex))[:20].hex()


def signing_bytes(tx: dict) -> bytes:
    return DOMAIN + canonical({k: tx[k] for k in BODY_FIELDS})


def tx_id(tx: dict) -> str:
    return crypto.sha256(signing_bytes(tx)).hex()


def create(key: crypto.SigningKey, tx_type: str, payload: dict, timestamp: int | None = None) -> dict:
    tx = {"version": TX_VERSION, "type": tx_type,
          # whole seconds: ms precision adds a fingerprinting signal and no value
          "timestamp": int(time.time()) if timestamp is None else timestamp,
          "nonce": crypto.random_bytes(16).hex(), "sender": key.public_hex, "payload": payload}
    msg = signing_bytes(tx)
    tx["signature"] = key.sign(msg)
    tx["id"] = crypto.sha256(msg).hex()
    validate(tx)
    return tx


def seal_text(passphrase: str, text: str) -> dict:
    return {"sealed": crypto.seal(passphrase, text.encode("utf-8"), aad=PAYLOAD_AAD)}


def open_text(passphrase: str, payload: dict) -> str:
    return crypto.open_sealed(passphrase, payload["sealed"], aad=PAYLOAD_AAD).decode("utf-8")


def signature_valid(tx: dict) -> bool:
    try:
        return crypto.verify(tx["sender"], tx["signature"], signing_bytes(tx))
    except (KeyError, SerializationError, ValueError):
        return False


def validate(tx: dict) -> None:
    """Full stateless validation. Raises TxError."""
    if not isinstance(tx, dict) or set(tx) != ALL_FIELDS:
        raise TxError("Transaktion hat fehlende oder unerwartete Felder.")
    if tx["version"] != TX_VERSION:
        raise TxError(f"Nicht unterstützte Transaktionsversion {tx['version']!r}")
    if tx["type"] not in _TYPES:
        raise TxError(f"Unbekannter Transaktionstyp {tx['type']!r}")
    ts = tx["timestamp"]
    if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
        raise TxError("Ungültiger Zeitstempel.")
    if not _is_hex(tx["nonce"], 32) or not _is_hex(tx["sender"], 64) or not _is_hex(tx["signature"], 128):
        raise TxError("Ungültige Kodierung von nonce/sender/signature.")
    try:
        size = len(canonical(tx))
    except SerializationError as e:
        raise TxError(str(e)) from None
    if size > MAX_TX_BYTES:
        raise TxError(f"Transaktion größer als {MAX_TX_BYTES} Bytes.")
    _TYPES[tx["type"]](tx["payload"])
    if tx["id"] != tx_id(tx):
        raise TxError("Transaktions-ID passt nicht zum Inhalt.")
    if not signature_valid(tx):
        raise TxError("Ungültige Signatur.")
