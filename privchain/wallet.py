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

from mnemonic import Mnemonic

FORMAT = "privchain-wallet"
# SLIP-0010 paths below the BIP-39 seed. 7563' is a PrivChain-specific purpose number.
NODE_PATH = (7563, 0, 0)          # block-signing authority key


USER_BRANCH = (7563, 1)          # parent of all user keys


def user_path(index: int) -> tuple[int, ...]:
    return (*USER_BRANCH, index)  # one-time transaction keys, used in order


def new_words() -> str:
    return Mnemonic("english").generate(strength=256)  # 24 words


def check_words(words: str) -> str:
    words = " ".join(words.lower().split())
    if not Mnemonic("english").check(words):
        raise WalletError("Wiederherstellungswörter ungültig (Tippfehler, falsche Reihenfolge oder fehlt ein Wort?)")
    return words


def seed(words: str) -> bytes:
    return Mnemonic.to_seed(words, "")


def user_branch(words: str) -> dict:
    """SLIP-0010 node at USER_BRANCH. Derives every user key but (hardened) never NODE_PATH – stored in the
    creator's user.wallet instead of the words, so the wallet password alone cannot yield the authority key."""
    key, chain = crypto.derive_node(seed(words), USER_BRANCH)
    return {"key": key.hex(), "chain": chain.hex()}
VERSION = 1
AAD = b"privchain/wallet/v1"


class WalletError(Exception):
    pass


class Wallet:
    def __init__(self, path: Path, password: str, entries: list[dict], kdf: dict | None = None,
                 words: str | None = None, next_index: int = 0, branch: dict | None = None):
        self.path, self._password, self._entries, self._kdf = Path(path), password, entries, kdf
        self._words, self._next, self._branch = words, next_index, branch

    def __repr__(self):
        return f"Wallet({self.path.name}, {len(self._entries)} keys)"

    @classmethod
    def create(cls, path, password: str, kdf: dict | None = None, words: str | None = None,
               branch: dict | None = None) -> "Wallet":
        path = Path(path)
        if path.exists():
            raise WalletError(f"Wallet existiert bereits: {path}")
        if len(password) < 8:
            raise WalletError("Das Passwort braucht mindestens 8 Zeichen.")
        w = cls(path, password, [], kdf, words, branch=branch)
        w.save()
        return w

    @classmethod
    def load(cls, path, password: str) -> "Wallet":
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise WalletError(f"Wallet nicht gefunden: {path}") from None
        if data.get("format") != FORMAT or data.get("version") != VERSION:
            raise WalletError("Keine unterstützte Wallet-Datei.")
        try:
            inner = json.loads(crypto.open_sealed(password, data["box"], AAD))
        except crypto.CryptoError as e:
            raise WalletError(str(e)) from None
        kdf = {k: data["box"]["kdf"][k] for k in ("t", "m", "p")}
        # wallets from 1.0–1.3 have no "words"/"next" and keep working with random keys;
        # creator wallets from 1.8.1 have "branch" instead of "words"
        return cls(path, password, inner["keys"], kdf, inner.get("words"), inner.get("next", 0), inner.get("branch"))

    def save(self) -> None:
        inner = {"keys": self._entries}
        if self._words:
            inner.update(words=self._words, next=self._next)
        if self._branch:
            inner.update(branch=self._branch, next=self._next)
        box = crypto.seal(self._password, canonical(inner), AAD, self._kdf)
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
        """Next key: derived from the recovery words if set up, otherwise random (legacy wallets)."""
        entry = {"label": label}
        if self._branch:
            parent = bytes.fromhex(self._branch["key"]), bytes.fromhex(self._branch["chain"])
            k = crypto.SigningKey(crypto.derive_node(None, (self._next,), parent)[0])
            entry["index"] = self._next
            self._next += 1
        elif self._words:
            k = crypto.derive_key(seed(self._words), user_path(self._next))
            entry["index"] = self._next
            self._next += 1
        else:
            k = crypto.SigningKey()
        self._entries.append({**entry, "pub": k.public_hex, "priv": k.raw().hex()})
        self.save()
        return k

    def add_key(self, key: crypto.SigningKey, label: str = "", index: int | None = None) -> None:
        """Store an externally derived key (node key, recovery). Index keeps derivation in sync."""
        entry = {"label": label, "pub": key.public_hex, "priv": key.raw().hex()}
        if index is not None:
            entry["index"] = index
            self._next = max(self._next, index + 1)
        self._entries.append(entry)
        self.save()

    @property
    def words(self) -> str | None:
        return self._words

    def set_words(self, words: str) -> None:
        """Attach recovery words to a wallet that has none. Only keys created afterwards are recoverable."""
        if self._words or self._branch:
            raise WalletError("Diese Wallet hat bereits Wiederherstellungswörter.")
        self._words, self._next = check_words(words), 0
        self.save()

    def words_to_branch(self) -> None:
        """Migration of 1.4–1.8 creator wallets: keep only the user branch (store the words in node.wallet first)."""
        self._branch, self._words = user_branch(self._words), None
        self.save()

    def keys(self) -> list[dict]:
        """Public info only."""
        return [{"label": e["label"], "pub": e["pub"], "address": address(e["pub"])} for e in self._entries]

    def key_for(self, addr_or_pub: str) -> crypto.SigningKey:
        for e in self._entries:
            if addr_or_pub in (e["pub"], address(e["pub"])):
                return crypto.SigningKey(bytes.fromhex(e["priv"]))
        raise WalletError("Schlüssel ist nicht in dieser Wallet.")

    def first_key(self) -> crypto.SigningKey:
        if not self._entries:
            raise WalletError("Wallet ist leer.")
        return crypto.SigningKey(bytes.fromhex(self._entries[0]["priv"]))

    def change_password(self, new_password: str) -> None:
        """Re-encrypts with a fresh salt and nonce."""
        if len(new_password) < 8:
            raise WalletError("Das Passwort braucht mindestens 8 Zeichen.")
        self._password = new_password
        self.save()


def show_words(user_path, node_path, wallet_pw: str, node_pw) -> str:
    """Recovery words of this installation. node_pw() is only called if node.wallet exists:
    the words also yield the authority key, so the node password is required as well."""
    user = Wallet.load(user_path, wallet_pw)
    words = user.words
    if Path(node_path).exists():
        nw = Wallet.load(node_path, node_pw())
        # migrate 1.4–1.8 creator wallets (also an old user.wallet copied back from a backup):
        # words live only in node.wallet, user.wallet keeps just the user-key branch
        if words and nw.words in (None, words):
            if not nw.words:
                nw.set_words(words)
            user.words_to_branch()
        words = user.words or nw.words
    if not words:
        raise WalletError("Noch keine Wiederherstellungswörter eingerichtet.")
    return words
