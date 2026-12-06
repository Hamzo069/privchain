"""Salted notarization (tx v2).

On chain stands only commit = SHA-256("privchain/notary/v2" || salt || file_sha256) with a random 16-byte salt,
so nobody can confirm a known or guessed file (e.g. a form document) from chain data alone. The salt stays in
the local salt store `<salt_dir>/<file_sha256>.json` (backed up like ots/) and in the exported proof;
whoever has file + salt can check the notarization on any node.
"""
import json
import os
from pathlib import Path

from . import crypto
from . import tx as txm
from .chain import ValidationError

FORMAT = "privchain-notary-proof"
SALT_BYTES = 16


def _check_sha(file_sha256: str) -> str:
    if not txm._hex64_lower(file_sha256):
        raise ValidationError("sha256 muss aus 64 kleingeschriebenen Hex-Zeichen bestehen.")
    return file_sha256


def check_salt(salt) -> str:
    if not txm._is_hex(salt, 2 * SALT_BYTES):
        raise ValidationError(f"Salt muss aus {2 * SALT_BYTES} Hex-Zeichen bestehen.")
    return salt.lower()


def _path(salt_dir, file_sha256: str) -> Path:
    return Path(salt_dir) / f"{_check_sha(file_sha256)}.json"


def entries(salt_dir, file_sha256: str) -> list[dict]:
    """Locally stored [{"salt", "tx"}] for a file hash."""
    p = _path(salt_dir, file_sha256)
    return json.loads(p.read_text(encoding="utf-8"))["entries"] if p.exists() else []


class AlreadyNotarized(ValidationError):
    pass


def notarize(chain, key: crypto.SigningKey, file_sha256: str, salt_dir, again: bool = False) -> tuple[dict, str]:
    """Create and submit a v2 notarization; the salt is stored locally before this returns.
    Refuses a file that is already notarized (confirmed or pending) unless `again`."""
    found = None if again else lookup(chain.store, salt_dir, file_sha256)
    if found:
        raise AlreadyNotarized(f"Diese Datei ist bereits notarisiert (Transaktion {found[0][0]['id'][:16]}…).")
    salt = crypto.random_bytes(SALT_BYTES).hex()
    t = txm.create(key, "notary", {"commit": txm.notary_commit(salt, _check_sha(file_sha256))}, chain=chain.chain_id)
    chain.submit(t)
    p = _path(salt_dir, file_sha256)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"entries": entries(salt_dir, file_sha256) + [{"salt": salt, "tx": t["id"]}]},
                              indent=1), encoding="utf-8")
    os.replace(tmp, p)  # atomic: a crash never leaves a half-written salt file
    return t, salt


def salts(salt_dir, file_sha256: str, salt: str | None = None) -> list[str]:
    """Locally known salts for this file plus an optional given one (no duplicates)."""
    out = [e["salt"] for e in entries(salt_dir, file_sha256)]
    if salt is not None and check_salt(salt) not in out:
        out.append(salt.lower())
    return out


def lookup(store, salt_dir, file_sha256: str, salt: str | None = None) -> list[tuple]:
    """All notarizations of a file: v1 by its bare hash, v2 by every known salt.
    [(tx, height|None)], confirmed oldest first, pending last (as store.find_digest)."""
    # a bare hash only matches v1 records and a commit only v2 ones (a v1 sha256 may equal some v2 commit)
    found = [f for f in store.find_digest(_check_sha(file_sha256)) if f[0]["version"] == 1]
    for s in salts(salt_dir, file_sha256, salt):
        found += [f for f in store.find_digest(txm.notary_commit(s, file_sha256)) if f[0]["version"] == 2]
    confirmed = sorted((f for f in found if f[1] is not None), key=lambda f: f[1])
    return confirmed + [f for f in found if f[1] is None]


def salt_of(t: dict, file_sha256: str, known: list[str]) -> str | None:
    """The salt that matches a v2 notarization tx (None for v1 or unknown)."""
    if t.get("version") != 2:
        return None
    return next((s for s in known if txm.notary_commit(s, file_sha256) == t["payload"]["commit"]), None)


def proof_json(file_sha256: str, salt: str, tx_id: str, genesis: str) -> dict:
    return {"format": FORMAT, "version": 2, "file_sha256": file_sha256, "salt": salt, "tx": tx_id, "chain": genesis}
