"""Data directory layout, node configuration and node-level operations (shared by CLI and app)."""
import json
import os
import re
import shutil
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import filelock

DB_FILE = "chain.db"
NODE_KEY_FILE = "node.wallet"     # PoA authority key (block production)
USER_WALLET_FILE = "user.wallet"  # user keys (transaction signing) – kept separate from node identity
CONFIG_FILE = "node.json"
_CONFIG_LOCK = threading.RLock()  # node.json is read-merge-written from several app threads
_config_depth = 0  # nesting of _config_locked() in the thread holding _CONFIG_LOCK
JOIN_PENDING = "join_pending"  # node.json key: genesis hash of a joined chain the user has not confirmed yet


class DataDir:
    def __init__(self, path):
        self.root = Path(path)
        self.db = self.root / DB_FILE
        self.node_key = self.root / NODE_KEY_FILE
        self.user_wallet = self.root / USER_WALLET_FILE
        self.config_path = self.root / CONFIG_FILE
        self.ots = self.root / "ots"  # OpenTimestamps proofs, one per file hash
        self.certs = self.root / "certs"  # copies of certificates this node issued (local only)
        self.notary = self.root / "notary"  # salts of v2 notarizations, one file per file hash (local only)

    @property
    def initialized(self) -> bool:
        return self.db.exists()

    @property
    def join_pending(self) -> str | None:
        """Genesis hash awaiting confirmation after a join; None = confirmed (also for nodes joined with 1.12)."""
        v = self.config().get(JOIN_PENDING)
        return v if isinstance(v, str) and v else None

    @contextmanager
    def _config_locked(self):
        """Thread lock + cross-process file lock (app and CLI); only the outermost level takes the file lock."""
        global _config_depth
        with _CONFIG_LOCK:
            if _config_depth:
                _config_depth += 1
                try:
                    yield
                finally:
                    _config_depth -= 1
                return
            with filelock.locked(self.config_path):
                _config_depth = 1
                try:
                    yield
                finally:
                    _config_depth = 0

    def config(self) -> dict:
        # read under the lock too: on Windows os.replace fails while another thread has the file open
        with self._config_locked():
            try:
                cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(cfg, dict):
                    return cfg
            except FileNotFoundError:
                return {}
            except ValueError:  # corrupt JSON / encoding
                pass
            try:  # set the broken file aside once so callers do not fail forever
                self.config_path.replace(self.config_path.with_name(f"{CONFIG_FILE}.corrupt-{int(time.time())}"))
            except OSError:
                pass
            return {}

    def write_config(self, cfg: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        with self._config_locked():
            tmp = self.config_path.with_name(CONFIG_FILE + ".tmp")
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            for attempt in range(20):  # Windows: a virus scanner may hold the file for a moment
                try:
                    os.replace(tmp, self.config_path)
                    break
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(0.05)

    def update_config(self, **values) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        with self._config_locked():
            self.write_config({**self.config(), **values})


def initialize(dd: DataDir, node_password: str, wallet_password: str) -> tuple[str, str]:
    """Create node key, user wallet and genesis block from fresh recovery words.
    Returns (genesis hash, the 24 recovery words) – the words must be shown to the user once."""
    from . import crypto
    from .chain import Blockchain
    from .storage import SQLiteStorage
    from .wallet import NODE_PATH, Wallet, WalletError, new_words, seed, user_branch

    if dd.db.exists() or dd.node_key.exists() or dd.user_wallet.exists():
        raise WalletError(f"{dd.root} already contains a chain")
    if min(len(node_password), len(wallet_password)) < 8:
        raise WalletError("Das Passwort braucht mindestens 8 Zeichen.")
    words = new_words()
    authority = crypto.derive_key(seed(words), NODE_PATH)
    # the words (-> authority key) live only in node.wallet; user.wallet gets the user branch
    node = Wallet.create(dd.node_key, node_password, words=words)
    node.add_key(authority, "authority")
    Wallet.create(dd.user_wallet, wallet_password, branch=user_branch(words))
    store = SQLiteStorage(dd.db)
    try:
        g = Blockchain.initialize(store, authority).genesis
    finally:
        store.close()
    dd.update_config(genesis_hash=g["hash"], created=g["header"]["timestamp"], recovery_words=True)
    return g["hash"], words


def join(dd: DataDir, lock, net, peer_addr: str, wallet_password: str) -> dict:
    """Join an existing chain: switch the network on, replicate the peer's chain, create a fresh user wallet.
    The chain stays join_pending until join_confirm() (survives reloads; the UI must show the genesis hash).
    On failure the network is switched off again if it was off before. -> {"genesis", "words", "sync"}"""
    from . import p2p
    from .chain import ValidationError
    from .wallet import Wallet, WalletError, new_words

    if len(wallet_password) < 8:
        raise WalletError("Das Passwort braucht mindestens 8 Zeichen.")
    if dd.initialized:
        raise ValidationError("Dieser Node hat bereits eine Blockchain.")
    was_on = bool(dd.config().get("network_enabled"))
    try:
        dd.update_config(network_enabled=True)
        net.start()
        net.wait_ready()
        peer = net.peer(peer_addr)
        with lock:
            genesis = p2p.join(dd, peer)
            dd.update_config(**{JOIN_PENDING: genesis})  # before anything else can fail: never unconfirmed + unlocked
            words = new_words()
            Wallet.create(dd.user_wallet, wallet_password, words=words)
            dd.update_config(recovery_words=True)
    except BaseException:
        if not was_on:
            dd.update_config(network_enabled=False)
            net.stop()
        raise
    try:
        synced = p2p.sync(dd, lock, peer)
    except p2p.PeerError as e:
        synced = {"error": str(e)}
    return {"genesis": genesis, "words": words, "sync": synced}


def join_confirm(dd: DataDir) -> None:
    """The user compared the genesis hash out of band: unlock writing."""
    from .chain import ValidationError

    if not dd.join_pending:
        raise ValidationError("Es gibt keinen Beitritt zu bestätigen.")
    dd.update_config(**{JOIN_PENDING: None})


def join_cancel(dd: DataDir, lock, net) -> None:
    """Genesis did not match: switch the network off, set the joined chain aside (renamed, never deleted).
    Only allowed while the join waits for confirmation."""
    from .chain import ValidationError

    if not dd.join_pending:
        raise ValidationError("Nichts abzubrechen.")
    net.stop()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    with lock, dd._config_locked():
        for f in (dd.db, dd.user_wallet, dd.config_path):
            if f.exists():
                f.replace(f.with_name(f"{f.name}.rejected-{stamp}"))
        dd.update_config(network_enabled=False)


GAP_LIMIT = 100  # stop scanning after this many unused derived keys in a row


def recover(dd: DataDir, store, words: str, wallet_password: str, node_password: str = "") -> dict:
    """Rebuild user.wallet (and node.wallet, if derivable) from recovery words.
    Existing wallet files are renamed, never overwritten."""
    from . import crypto
    from .tx import address
    from .wallet import NODE_PATH, Wallet, WalletError, check_words, seed, user_branch, user_path

    words = check_words(words)
    if len(wallet_password) < 8:
        raise WalletError("Das Passwort braucht mindestens 8 Zeichen.")
    s = seed(words)
    txs = [t for _, _, b in store.iter_blocks() for t in b["txs"]] + store.mempool()
    senders = {t["sender"] for t in txs} | {c["pub"] for t in txs for c in t.get("cosigners", ())}
    # keys that only ever received tokens appear by address (token_create.to, transfer.to/.change, v2 outputs.to)
    receivers = {t["payload"].get(f) for t in txs if t["type"] in ("token_create", "transfer") for f in ("to", "change")}
    receivers |= {o["to"] for t in txs if t["type"] == "transfer" for o in t["payload"].get("outputs", ())}
    issuers = {t["sender"] for t in txs if t["type"] == "cert_issue"}
    found, i, misses = [], 0, 0
    while misses < GAP_LIMIT:
        k = crypto.derive_key(s, user_path(i))
        if k.public_hex in senders or address(k.public_hex) in receivers:
            found.append((i, k))
            misses = 0
        else:
            misses += 1
        i += 1
    authority = crypto.derive_key(s, NODE_PATH)
    node_ok = authority.public_hex in store.get_block(0)["header"]["extra"].get("authorities", [])
    if node_ok and len(node_password) < 8:
        raise WalletError("Das Node-Passwort braucht mindestens 8 Zeichen.")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    targets = [dd.user_wallet] + ([dd.node_key] if node_ok else [])
    for f in targets:
        if f.exists():
            f.replace(f.with_name(f"{f.name}.before-recovery-{stamp}"))
    # creator: words only in node.wallet (see initialize); participant: words in user.wallet
    w = Wallet.create(dd.user_wallet, wallet_password, words=None if node_ok else words,
                      branch=user_branch(words) if node_ok else None)
    for index, k in found:
        w.add_key(k, "issuer" if k.public_hex in issuers else "recovered", index)
    if node_ok:
        Wallet.create(dd.node_key, node_password, words=words).add_key(authority, "authority")
    dd.update_config(recovery_words=True)
    return {"keys_recovered": len(found), "node_key_recovered": node_ok}


def backup(dd: DataDir, dest: Path, store) -> Path:
    """Chain (consistent SQLite copy) + encrypted wallets + node.json into a new directory."""
    base, n = Path(dest), 1
    while True:  # auto-named backups get a -2, -3 ... suffix if the second is already taken
        dest = base if n == 1 else base.with_name(f"{base.name}-{n}")
        part = dest.with_name(dest.name + ".partial")
        try:
            if dest.exists():
                raise FileExistsError(f"{dest} already exists")
            part.mkdir(parents=True)
            break
        except FileExistsError:
            if not BACKUP_NAME.match(base.name):
                raise
            n += 1
    try:  # fill <dest>.partial, publish by rename only when complete
        store.backup(part / dd.db.name)
        for f in (dd.node_key, dd.user_wallet, dd.config_path):
            if f.exists():
                shutil.copy2(f, part / f.name)
        for d in (dd.ots, dd.certs, dd.notary, dd.root / "tor" / "hs"):  # tor/hs = onion identity (keys only)
            if d.exists():
                shutil.copytree(d, part / d.relative_to(dd.root))
        part.rename(dest)
    except BaseException:
        shutil.rmtree(part, ignore_errors=True)
        raise
    return dest


def backup_name() -> str:
    return f"privchain-backup-{time.strftime('%Y%m%d-%H%M%S')}"


BACKUP_NAME = re.compile(r"^privchain-backup-\d{8}-\d{6}(-\d+)?$")
AUTO_BACKUP_INTERVAL = 24 * 3600
AUTO_BACKUP_KEEP = 10


def auto_backup(dd: DataDir, store, force: bool = False, now: float | None = None) -> str | None:
    """Daily backup into the configured folder; keeps the newest AUTO_BACKUP_KEEP.
    Returns the new backup path, or None if nothing was due. Errors are recorded in node.json."""
    cfg, now = dd.config(), time.time() if now is None else now
    target = cfg.get("auto_backup_dir")
    if not target or (not force and now - cfg.get("last_auto_backup", 0) < AUTO_BACKUP_INTERVAL):
        return None
    target = Path(target)
    if not target.is_dir():  # e.g. USB stick not plugged in – try again later
        dd.update_config(last_auto_backup_error=f"Ordner nicht erreichbar: {target}")
        return None
    try:
        dest = backup(dd, target / backup_name(), store)
    except (OSError, sqlite3.Error) as e:
        dd.update_config(last_auto_backup_error=f"{type(e).__name__}: {e}")
        return None
    # prune: only our own folders (exact name pattern), oldest first by name = by time
    ours = sorted((p for p in target.iterdir() if p.is_dir() and BACKUP_NAME.match(p.name)),
                  key=lambda p: (p.name[:32], int(p.name[33:] or 0)))  # 32 = len("privchain-backup-YYYYMMDD-HHMMSS")
    for old in ours[:-AUTO_BACKUP_KEEP]:
        shutil.rmtree(old)
    dd.update_config(last_auto_backup=int(now), last_auto_backup_error=None)
    return str(dest)
