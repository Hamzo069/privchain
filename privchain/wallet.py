"""Encrypted key store (wallet).

File format (JSON):
  {"format": "privchain-wallet", "version": 1, "box": <Argon2id + AES-256-GCM sealed JSON>}

Everything – private keys, public keys, labels – is inside the encrypted box, so a stolen
wallet file reveals neither keys nor which addresses belong together.
Writes are atomic (temp file + rename) so a crash cannot destroy the wallet.
"""
import json
import os
from pathlib import Path

from . import crypto
from .serialize import canonical
from .tx import address

FORMAT = "privchain-wallet"
VERSION = 1
AAD = b"privchain/wallet/v1"


class WalletError(Exception):
    pass


class Wallet:
    def __init__(self, path: Path, password: str, entries: list[dict], kdf: dict | None = None):
        self.path, self._password, self._entries, self._kdf = Path(path), password, entries, kdf

    def __repr__(self):
        return f"Wallet({self.path.name}, {len(self._entries)} keys)"

    @classmethod
    def create(cls, path, password: str, kdf: dict | None = None) -> "Wallet":
        path = Path(path)
        if path.exists():
            raise WalletError(f"wallet already exists: {path}")
        if len(password) < 8:
            raise WalletError("password must have at least 8 characters")
        w = cls(path, password, [], kdf)
        w.save()
        return w

    @classmethod
    def load(cls, path, password: str) -> "Wallet":
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise WalletError(f"wallet not found: {path}") from None
        if data.get("format") != FORMAT or data.get("version") != VERSION:
            raise WalletError("not a supported wallet file")
        try:
            inner = json.loads(crypto.open_sealed(password, data["box"], AAD))
        except crypto.CryptoError as e:
            raise WalletError(str(e)) from None
        kdf = {k: data["box"]["kdf"][k] for k in ("t", "m", "p")}
        return cls(path, password, inner["keys"], kdf)

    def save(self) -> None:
        box = crypto.seal(self._password, canonical({"keys": self._entries}), AAD, self._kdf)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"format": FORMAT, "version": VERSION, "box": box}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)  # no-op semantics on Windows; user profile ACLs apply there
        except OSError:
            pass

    def new_key(self, label: str = "") -> crypto.SigningKey:
        k = crypto.SigningKey()
        self._entries.append({"label": label, "pub": k.public_hex, "priv": k.raw().hex()})
        self.save()
        return k

    def keys(self) -> list[dict]:
        """Public info only."""
        return [{"label": e["label"], "pub": e["pub"], "address": address(e["pub"])} for e in self._entries]

    def key_for(self, addr_or_pub: str) -> crypto.SigningKey:
        for e in self._entries:
            if addr_or_pub in (e["pub"], address(e["pub"])):
                return crypto.SigningKey(bytes.fromhex(e["priv"]))
        raise WalletError("key not in this wallet")

    def first_key(self) -> crypto.SigningKey:
        if not self._entries:
            raise WalletError("wallet is empty")
        return crypto.SigningKey(bytes.fromhex(self._entries[0]["priv"]))

    def change_password(self, new_password: str) -> None:
        """Re-encrypts with a fresh salt and nonce."""
        if len(new_password) < 8:
            raise WalletError("password must have at least 8 characters")
        self._password = new_password
        self.save()
