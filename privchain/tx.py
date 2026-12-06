"""Transactions.

A transaction is a plain dict (JSON-compatible, canonically serialized):

  version, type, timestamp (unix seconds), nonce (random 128 bit), sender (Ed25519 pubkey hex),
  payload (type-specific), signature, id

  id        = SHA-256( "privchain/tx/v1" || canonical(body) )   body = everything except id/signature
  signature = Ed25519 over the same bytes

The id does not cover the signature, so signature malleability cannot change a tx id.
New transaction types are added with @register_type – the core does not change.

Version 2 (all new txs) adds `chain` (genesis hash of the target chain) to the signed body and signs under
"privchain/tx/v2", so a tx cannot be replayed onto another chain. A multi-input transfer also carries
`cosigners` [{pub, sig}] over the same bytes. Version 1 stays valid so existing chains keep validating.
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
DOMAIN_V2 = b"privchain/tx/v2"
BODY_FIELDS_V2 = ("version", "chain", "type", "timestamp", "nonce", "sender", "payload")
ALL_FIELDS_V2 = set(BODY_FIELDS_V2) | {"signature", "id"}
MAX_COSIGNERS = 7
# consensus rule for sealed v2 payloads: frozen copy of crypto.DEFAULT_KDF (1.12), must never follow later changes
CONSENSUS_KDF = {"t": 3, "m": 65536, "p": 4}
NOTARY_DOMAIN = b"privchain/notary/v2"
PAYLOAD_AAD = b"privchain/tx-payload/v1"

_TYPES: dict = {}


class TxError(ValueError):
    pass


def register_type(name: str):
    """Decorator: register a payload validator `fn(payload, version=1)` for a tx type (extension point)."""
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
def _validate_data(payload, version=1):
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
            if version >= 2 and any(kdf[k] != CONSENSUS_KDF[k] for k in ("t", "m", "p")):
                raise TxError("Verschlüsselungsparameter weichen von den Standardwerten ab.")
        except (TypeError, KeyError, crypto.CryptoError) as e:
            raise TxError(f"Ungültiger verschlüsselter Inhalt: {e}") from None
        if c["alg"] != "aes-256-gcm" or not _is_hex(kdf["salt"], 32) or not _is_hex(c["nonce"], 24) \
                or not isinstance(c["ct"], str) or not _is_hex(c["ct"], len(c["ct"])) or len(c["ct"]) < 32:
            raise TxError("Ungültige Kodierung des verschlüsselten Inhalts.")
        return
    raise TxError('data-payload muss {"text": ...} oder {"sealed": ...} sein.')


def _hex64_lower(v) -> bool:
    return _is_hex(v, 64) and v == v.lower()


@register_type("notary")
def _validate_notary(payload, version=1):
    """Proof of existence. v1: the bare SHA-256 of a file. v2: a salted commitment (notary_commit) –
    no name, size or content either way (privacy)."""
    if version >= 2:
        if not isinstance(payload, dict) or set(payload) != {"commit"} or not _hex64_lower(payload["commit"]):
            raise TxError('notary-payload muss {"commit": <64 kleingeschriebene Hex-Zeichen>} sein.')
        return
    if not isinstance(payload, dict) or set(payload) != {"sha256"}:
        raise TxError('notary-payload muss {"sha256": <64 Hex-Zeichen>} sein.')
    if not _hex64_lower(payload["sha256"]):
        raise TxError("sha256 muss aus 64 kleingeschriebenen Hex-Zeichen bestehen.")


def notary_commit(salt_hex: str, file_sha256: str) -> str:
    """v2 notarization: without the 16-byte salt a known or guessed file cannot be matched to the chain."""
    return crypto.sha256(NOTARY_DOMAIN + bytes.fromhex(salt_hex) + bytes.fromhex(file_sha256)).hex()


def address(pub_hex: str) -> str:
    """Display address derived from a public key. Contains no personal data."""
    return "pc1" + crypto.sha256(bytes.fromhex(pub_hex))[:20].hex()


def signing_bytes(tx: dict) -> bytes:
    if tx.get("version") == 2:
        return DOMAIN_V2 + canonical({k: tx[k] for k in BODY_FIELDS_V2})
    return DOMAIN + canonical({k: tx[k] for k in BODY_FIELDS})


def tx_id(tx: dict) -> str:
    return crypto.sha256(signing_bytes(tx)).hex()


def create(key: crypto.SigningKey, tx_type: str, payload: dict, timestamp: int | None = None, *,
           chain: str | None = None, cosign=()) -> dict:
    """chain = genesis hash of the target chain -> v2 (production); chain=None -> v1 (tests/fixtures only).
    cosign: the other input keys of a multi-input transfer (v2)."""
    tx = {"version": TX_VERSION if chain is None else 2, "type": tx_type,
          # whole seconds: ms precision adds a fingerprinting signal and no value
          "timestamp": int(time.time()) if timestamp is None else timestamp,
          "nonce": crypto.random_bytes(16).hex(), "sender": key.public_hex, "payload": payload}
    if chain is not None:
        tx["chain"] = chain
    msg = signing_bytes(tx)
    tx["signature"] = key.sign(msg)
    tx["id"] = crypto.sha256(msg).hex()
    if cosign:
        tx["cosigners"] = sorted(({"pub": k.public_hex, "sig": k.sign(msg)} for k in cosign), key=lambda c: c["pub"])
    validate(tx)
    return tx


def seal_text(passphrase: str, text: str) -> dict:
    return {"sealed": crypto.seal(passphrase, text.encode("utf-8"), aad=PAYLOAD_AAD)}


def open_text(passphrase: str, payload: dict) -> str:
    return crypto.open_sealed(passphrase, payload["sealed"], aad=PAYLOAD_AAD, strict=True).decode("utf-8")


def signature_valid(tx: dict) -> bool:
    try:
        return crypto.verify(tx["sender"], tx["signature"], signing_bytes(tx))
    except (KeyError, SerializationError, ValueError):
        return False


def validate(tx: dict) -> None:
    """Full stateless validation. Raises TxError. The chain binding of v2 is checked by the chain."""
    if not isinstance(tx, dict):
        raise TxError("Transaktion hat fehlende oder unerwartete Felder.")
    v = tx.get("version")
    if v == 2 and not isinstance(v, bool):
        if set(tx) - {"cosigners"} != ALL_FIELDS_V2:
            raise TxError("Transaktion hat fehlende oder unerwartete Felder.")
        if not _hex64_lower(tx["chain"]):
            raise TxError("Ungültige Kodierung von chain.")
    elif set(tx) != ALL_FIELDS:
        raise TxError("Transaktion hat fehlende oder unerwartete Felder.")
    elif tx["version"] != TX_VERSION:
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
    _TYPES[tx["type"]](tx["payload"], tx["version"])
    if tx["id"] != tx_id(tx):
        raise TxError("Transaktions-ID passt nicht zum Inhalt.")
    if not signature_valid(tx):
        raise TxError("Ungültige Signatur.")
    if tx["version"] == 2:
        _check_cosigners(tx)


def _check_cosigners(tx: dict) -> None:
    """v2: the keys that signed a transfer are exactly its inputs (sender + cosigners, each signature checked)."""
    cos = tx.get("cosigners")
    if "cosigners" in tx:  # presence, not truthiness: "cosigners": null would change the bytes but not the id
        if tx["type"] != "transfer" or not isinstance(cos, list) or not 1 <= len(cos) <= MAX_COSIGNERS:
            raise TxError(f"cosigners nur bei Überweisungen, 1 bis {MAX_COSIGNERS} Einträge.")
        if any(not isinstance(c, dict) or set(c) != {"pub", "sig"} or not _hex64_lower(c["pub"])
               or not _is_hex(c["sig"], 128) for c in cos):
            raise TxError("Ungültige Kodierung von cosigners.")
        pubs = [c["pub"] for c in cos]
        if pubs != sorted(set(pubs)) or tx["sender"] in pubs:
            raise TxError("cosigners müssen sortiert und eindeutig sein und dürfen den Absender nicht enthalten.")
        msg = signing_bytes(tx)
        if not all(crypto.verify(c["pub"], c["sig"], msg) for c in cos):
            raise TxError("Ungültige Mitsignatur.")
    if tx["type"] == "transfer":
        keys = [tx["sender"]] + [c["pub"] for c in cos or ()]
        if sorted(address(k) for k in keys) != sorted(i["from"] for i in tx["payload"]["inputs"]):
            raise TxError("Die Signaturen passen nicht zu den Eingangsadressen.")
