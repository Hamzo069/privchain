"""Data directory layout, node configuration and node-level operations (shared by CLI and app)."""
import json
import shutil
import time
from pathlib import Path

DB_FILE = "chain.db"
NODE_KEY_FILE = "node.wallet"     # PoA authority key (block production)
USER_WALLET_FILE = "user.wallet"  # user keys (transaction signing) – kept separate from node identity
CONFIG_FILE = "node.json"


class DataDir:
    def __init__(self, path):
        self.root = Path(path)
        self.db = self.root / DB_FILE
        self.node_key = self.root / NODE_KEY_FILE
        self.user_wallet = self.root / USER_WALLET_FILE
        self.config_path = self.root / CONFIG_FILE
        self.ots = self.root / "ots"  # OpenTimestamps proofs, one per file hash

    @property
    def initialized(self) -> bool:
        return self.db.exists()

    def config(self) -> dict:
        try:
            return json.loads(self.config_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def write_config(self, cfg: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    def update_config(self, **values) -> None:
        self.write_config({**self.config(), **values})


def initialize(dd: DataDir, node_password: str, wallet_password: str) -> tuple[str, str]:
    """Create node key, user wallet and genesis block from fresh recovery words.
    Returns (genesis hash, the 24 recovery words) – the words must be shown to the user once."""
    from . import crypto
    from .chain import Blockchain
    from .storage import SQLiteStorage
    from .wallet import NODE_PATH, Wallet, WalletError, new_words, seed

    if dd.db.exists() or dd.node_key.exists() or dd.user_wallet.exists():
        raise WalletError(f"{dd.root} already contains a chain")
    if min(len(node_password), len(wallet_password)) < 8:
        raise WalletError("password must have at least 8 characters")
    words = new_words()
    authority = crypto.derive_key(seed(words), NODE_PATH)
    node = Wallet.create(dd.node_key, node_password)
    node.add_key(authority, "authority")
    Wallet.create(dd.user_wallet, wallet_password, words=words)
    store = SQLiteStorage(dd.db)
    try:
        g = Blockchain.initialize(store, authority).genesis
    finally:
        store.close()
    dd.update_config(genesis_hash=g["hash"], created=g["header"]["timestamp"], recovery_words=True)
    return g["hash"], words


GAP_LIMIT = 100  # stop scanning after this many unused derived keys in a row


def recover(dd: DataDir, store, words: str, wallet_password: str, node_password: str = "") -> dict:
    """Rebuild user.wallet (and node.wallet, if derivable) from recovery words.
    Existing wallet files are renamed, never overwritten."""
    from . import crypto
    from .wallet import NODE_PATH, Wallet, WalletError, check_words, seed, user_path

    words = check_words(words)
    if len(wallet_password) < 8:
        raise WalletError("password must have at least 8 characters")
    s = seed(words)
    senders = {t["sender"] for _, _, b in store.iter_blocks() for t in b["txs"]} | {t["sender"] for t in store.mempool()}
    found, i, misses = [], 0, 0
    while misses < GAP_LIMIT:
        k = crypto.derive_key(s, user_path(i))
        if k.public_hex in senders:
            found.append((i, k))
            misses = 0
        else:
            misses += 1
        i += 1
    authority = crypto.derive_key(s, NODE_PATH)
    node_ok = authority.public_hex in store.get_block(0)["header"]["extra"].get("authorities", [])
    if node_ok and len(node_password) < 8:
        raise WalletError("node password must have at least 8 characters")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    targets = [dd.user_wallet] + ([dd.node_key] if node_ok else [])
    for f in targets:
        if f.exists():
            f.replace(f.with_name(f"{f.name}.before-recovery-{stamp}"))
    w = Wallet.create(dd.user_wallet, wallet_password, words=words)
    for index, k in found:
        w.add_key(k, "recovered", index)
    if node_ok:
        Wallet.create(dd.node_key, node_password).add_key(authority, "authority")
    dd.update_config(recovery_words=True)
    return {"keys_recovered": len(found), "node_key_recovered": node_ok}


def backup(dd: DataDir, dest: Path, store) -> Path:
    """Chain (consistent SQLite copy) + encrypted wallets + node.json into a new directory."""
    dest = Path(dest)
    if dest.exists():
        raise FileExistsError(f"{dest} already exists")
    dest.mkdir(parents=True)
    store.backup(dest / dd.db.name)
    for f in (dd.node_key, dd.user_wallet, dd.config_path):
        if f.exists():
            shutil.copy2(f, dest / f.name)
    if dd.ots.exists():
        shutil.copytree(dd.ots, dest / dd.ots.name)
    return dest


def backup_name() -> str:
    return f"privchain-backup-{time.strftime('%Y%m%d-%H%M%S')}"
