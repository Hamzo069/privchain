"""SQLite storage (v1 backend).

The public methods of `SQLiteStorage` are the storage contract; another backend
(e.g. RocksDB) implements the same methods. Blocks are stored as their canonical JSON,
so the database can be inspected and re-verified with any SQLite tool – the `txs`
table is only an index into the block JSON, not a second source of truth.
"""
import os
import shutil
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from .serialize import canonical, loads

MEMPOOL_TTL = 24 * 3600  # pending txs whose own timestamp is older are dropped (spam must not stay forever)
INTEGRITY_TTL = 600  # s; PRAGMA integrity_check reads the whole file, so read requests reuse its result
_INTEGRITY: dict[str, tuple] = {}  # realpath -> (tip, monotonic time, result)
_LIVE = "json_extract(raw, '$.timestamp') >= ?"

# Index i = migration to schema version i+1. Append only, never edit an applied migration.
MIGRATIONS = [
    """
    CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, raw TEXT NOT NULL);
    CREATE TABLE txs (id TEXT PRIMARY KEY, height INTEGER NOT NULL REFERENCES blocks(height), idx INTEGER NOT NULL);
    CREATE TABLE mempool (id TEXT PRIMARY KEY, raw TEXT NOT NULL, seq INTEGER NOT NULL);
    """,
    # v2: index of notarized file digests (derived data; the block JSON stays the source of truth)
    """
    CREATE TABLE digests (sha256 TEXT NOT NULL, tx_id TEXT NOT NULL REFERENCES txs(id), PRIMARY KEY (sha256, tx_id));
    """,
]
SCHEMA_VERSION = len(MIGRATIONS)


class StorageError(Exception):
    pass


class SQLiteStorage:
    def __init__(self, path: str | Path, readonly: bool = False):
        self.path = Path(path)
        if readonly:
            if not self.path.exists():
                raise StorageError(f"Datenbank nicht gefunden: {self.path}")
            self.db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path)
        self.readonly = readonly
        self._batch = False
        try:
            if not readonly:
                self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA foreign_keys=ON")
            if not readonly:
                self.migrate()
            elif self.schema_version() > SCHEMA_VERSION:
                # older schemas stay readable (e.g. validating an old backup); writers migrate them
                raise StorageError("Die Datenbank stammt von einer neueren PrivChain-Version.")
        except BaseException:
            self.db.close()  # a broken file must not stay locked (Windows)
            raise

    # -- schema --------------------------------------------------------------
    def schema_version(self) -> int:
        return self.db.execute("PRAGMA user_version").fetchone()[0]

    def migrate(self) -> None:
        current = self.schema_version()
        if current > SCHEMA_VERSION:
            raise StorageError(f"Datenbankschema {current} ist neuer als diese Software ({SCHEMA_VERSION}).")
        for v in range(current, SCHEMA_VERSION):
            self.db.executescript(f"BEGIN; {MIGRATIONS[v]} PRAGMA user_version={v + 1}; COMMIT;")

    # -- blocks --------------------------------------------------------------
    def height(self) -> int:
        """Height of the last block, -1 if empty."""
        r = self.db.execute("SELECT MAX(height) FROM blocks").fetchone()[0]
        return -1 if r is None else r

    def tip(self) -> tuple[int, str] | None:
        """(height, hash) of the last block without parsing it; None if empty."""
        r = self.db.execute("SELECT height, hash FROM blocks ORDER BY height DESC LIMIT 1").fetchone()
        return tuple(r) if r else None

    def block_hash(self, height: int) -> str | None:
        r = self.db.execute("SELECT hash FROM blocks WHERE height=?", (height,)).fetchone()
        return r[0] if r else None

    def get_block(self, height: int) -> dict | None:
        r = self.db.execute("SELECT raw FROM blocks WHERE height=?", (height,)).fetchone()
        return loads(r[0]) if r else None

    def get_block_by_hash(self, h: str) -> dict | None:
        r = self.db.execute("SELECT raw FROM blocks WHERE hash=?", (h,)).fetchone()
        return loads(r[0]) if r else None

    def iter_blocks(self, start: int = 0):
        """Yields (stored_height, stored_hash, block_dict) in order."""
        for height, h, raw in self.db.execute(
                "SELECT height, hash, raw FROM blocks WHERE height>=? ORDER BY height", (start,)):
            yield height, h, loads(raw)

    def append_block(self, block: dict) -> None:
        """Atomically store a block, index its txs and drop them from the mempool."""
        if not self._batch:
            with self.db:
                self._insert_block(block)
            return
        self.db.execute("SAVEPOINT block")  # inside batch(): the block stays all-or-nothing
        try:
            self._insert_block(block)
        except BaseException:
            self.db.execute("ROLLBACK TO block")
            raise
        finally:
            self.db.execute("RELEASE block")

    @contextmanager
    def batch(self):
        """Group append_block calls into one transaction: one fsync per batch instead of per block.
        Blocks appended before an error are kept (committed on exit), like separate append_block calls."""
        self.db.execute("BEGIN")
        self._batch = True
        try:
            yield
        finally:
            self._batch = False
            self.db.commit()

    def _insert_block(self, block: dict) -> None:
        self.db.execute("INSERT INTO blocks(height, hash, raw) VALUES (?,?,?)",
                        (block["header"]["height"], block["hash"], canonical(block).decode()))
        for i, tx in enumerate(block["txs"]):
            self.db.execute("INSERT INTO txs(id, height, idx) VALUES (?,?,?)", (tx["id"], block["header"]["height"], i))
            self.db.execute("DELETE FROM mempool WHERE id=?", (tx["id"],))
            digest = _digest(tx)
            if digest:
                self.db.execute("INSERT INTO digests(sha256, tx_id) VALUES (?,?)", (digest, tx["id"]))

    # -- transactions --------------------------------------------------------
    def get_tx(self, tx_id: str):
        """Returns (tx, height) for confirmed, (tx, None) for pending, or None."""
        r = self.db.execute("SELECT height, idx FROM txs WHERE id=?", (tx_id,)).fetchone()
        if r:
            return self.get_block(r[0])["txs"][r[1]], r[0]
        r = self.db.execute("SELECT raw FROM mempool WHERE id=?", (tx_id,)).fetchone()
        return (loads(r[0]), None) if r else None

    def find_digest(self, sha256: str) -> list:
        """All notarizations of a file hash: [(tx, height_or_None), ...], oldest first, pending last.
        Results are re-read from block data and re-checked, so a tampered index cannot fake a proof."""
        out = []
        for (tx_id,) in self.db.execute("SELECT tx_id FROM digests WHERE sha256=?", (sha256,)).fetchall():
            found = self.get_tx(tx_id)
            if found and _digest(found[0]) == sha256:
                out.append(found)
        out.sort(key=lambda f: f[1])
        out += [(t, None) for t in self.mempool() if _digest(t) == sha256]
        return out

    def has_tx(self, tx_id: str) -> bool:
        return self.get_tx(tx_id) is not None

    def tx_ids(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT id FROM txs")}

    def tx_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM txs").fetchone()[0]

    def mempool_add(self, tx: dict) -> None:
        with self.db:
            self.db.execute(f"DELETE FROM mempool WHERE NOT {_LIVE}", (_cutoff(),))
            seq = self.db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM mempool").fetchone()[0]
            self.db.execute("INSERT INTO mempool(id, raw, seq) VALUES (?,?,?)", (tx["id"], canonical(tx).decode(), seq))

    def mempool(self, limit: int = 1000) -> list[dict]:
        rows = self.db.execute(f"SELECT raw FROM mempool WHERE {_LIVE} ORDER BY seq LIMIT ?", (_cutoff(), limit))
        return [loads(r[0]) for r in rows]

    def mempool_remove(self, tx_id: str) -> None:
        with self.db:
            self.db.execute("DELETE FROM mempool WHERE id=?", (tx_id,))

    def mempool_count(self) -> int:
        return self.db.execute(f"SELECT COUNT(*) FROM mempool WHERE {_LIVE}", (_cutoff(),)).fetchone()[0]

    # -- maintenance ---------------------------------------------------------
    def integrity_check(self) -> str:
        return self.db.execute("PRAGMA integrity_check").fetchone()[0]

    def size_bytes(self) -> int:
        return self.path.stat().st_size if self.path.exists() else 0

    def backup(self, dest: str | Path) -> Path:
        """Consistent online copy via SQLite's backup API. Refuses to overwrite."""
        dest = Path(dest)
        if dest.exists():
            raise StorageError(f"Backup-Ziel existiert bereits: {dest}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        out = sqlite3.connect(dest)
        try:
            self.db.backup(out)
        finally:
            out.close()
        return dest

    def close(self) -> None:
        self.db.close()


def integrity_cached(store: SQLiteStorage, refresh: bool = False) -> str:
    """integrity_check() for read requests: recomputed when the tip changed, at most every INTEGRITY_TTL.
    refresh=True runs it now and stores the result (the "Vollständig prüfen" path)."""
    key, tip, now = os.path.realpath(store.path), store.tip(), time.monotonic()
    c = _INTEGRITY.get(key)
    if refresh or c is None or (c[0] != tip and now - c[1] >= INTEGRITY_TTL):
        c = _INTEGRITY[key] = (tip, now, store.integrity_check())
    return c[2]


def _cutoff() -> int:
    return int(time.time()) - MEMPOOL_TTL


def _digest(tx: dict) -> str | None:
    if tx.get("type") == "notary" and isinstance(tx.get("payload"), dict):
        return tx["payload"].get("commit" if tx.get("version") == 2 else "sha256")  # v2: salted commitment
    return None


def replace_database(src: str | Path, dest: str | Path) -> Path | None:
    """Copy src over dest, keeping the old dest as *.before-restore. Returns that path."""
    src, dest = Path(src), Path(dest)
    old = None
    if dest.exists():
        old = dest.with_suffix(dest.suffix + ".before-restore")
        if old.exists():
            raise StorageError(f"{old} exists; move it away first")
        dest.replace(old)
    shutil.copyfile(src, dest)
    return old
