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


def initialize(dd: DataDir, node_password: str, wallet_password: str) -> str:
    """Create node key, user wallet and genesis block. Returns the genesis hash."""
    from .chain import Blockchain
    from .storage import SQLiteStorage
    from .wallet import Wallet, WalletError

    if dd.db.exists() or dd.node_key.exists() or dd.user_wallet.exists():
        raise WalletError(f"{dd.root} already contains a chain")
    if min(len(node_password), len(wallet_password)) < 8:
        raise WalletError("password must have at least 8 characters")
    authority = Wallet.create(dd.node_key, node_password).new_key("authority")
    Wallet.create(dd.user_wallet, wallet_password)
    store = SQLiteStorage(dd.db)
    try:
        g = Blockchain.initialize(store, authority).genesis
    finally:
        store.close()
    dd.update_config(genesis_hash=g["hash"], created=g["header"]["timestamp"])
    return g["hash"]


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
