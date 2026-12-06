"""Check and restore a backup folder written by node.backup (shared by CLI and app).

Callers must close all their own SQLite handles on the data folder and stop the network first:
Windows cannot rename an open file. A locked file makes restore fail cleanly (RestoreError),
with the current data left as it was.
"""
import contextlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path

from .chain import Blockchain
from .node import _CONFIG_LOCK, CONFIG_FILE, DB_FILE, NODE_KEY_FILE, USER_WALLET_FILE, DataDir
from .storage import SQLiteStorage, StorageError

try:
    from . import filelock  # I-N1 (P-NET): cross-process lock on node.json
except ImportError:  # shortcut: no-op while filelock.py is not merged yet; remove the fallback once it is
    filelock = None

BACKUP_FILES = (DB_FILE, NODE_KEY_FILE, USER_WALLET_FILE, CONFIG_FILE)
BACKUP_DIRS = ("ots", "certs", "notary", "tor/hs")
ONION_DIR = "tor/hs"


class RestoreError(Exception):
    pass


def _db_of(src: Path) -> Path:
    return src / DB_FILE if src.is_dir() else src


def check(src, dd: DataDir | None = None) -> dict:
    """Validate a backup folder (or a bare .db file) without modifying anything.
    dd: the current data folder, for the genesis comparison (D6) and as fallback for the pinned genesis."""
    src = Path(src)
    errors, blocks, genesis, contents = [], 0, None, []
    cur = dd.config() if dd else {}
    if not src.exists():
        errors.append(f"Backup nicht gefunden: {src}")
    else:
        contents = [n for n in BACKUP_FILES + BACKUP_DIRS if (src / n).exists()] if src.is_dir() else [DB_FILE]
        pinned = cur.get("genesis_hash")
        if src.is_dir():
            if USER_WALLET_FILE not in contents:
                errors.append(f"{USER_WALLET_FILE} fehlt im Backup.")
            for n in (NODE_KEY_FILE, USER_WALLET_FILE, CONFIG_FILE):
                if n in contents:
                    try:
                        data = json.loads((src / n).read_text(encoding="utf-8"))
                        if n == CONFIG_FILE:
                            pinned = data.get("genesis_hash")
                    except (OSError, ValueError, AttributeError):
                        errors.append(f"{n} im Backup ist beschädigt.")
        try:
            store = SQLiteStorage(_db_of(src), readonly=True)
            try:
                integrity = store.integrity_check()
                if integrity != "ok":
                    errors.append(f"Datenbank beschädigt: {integrity}")
                else:
                    rep = Blockchain(store).validate_chain(pinned)
                    errors += rep["errors"]
                    blocks = rep["blocks_checked"]
                    g = store.get_block(0)
                    genesis = g and g.get("hash")
            finally:
                store.close()
        except (StorageError, sqlite3.Error, ValueError) as e:
            errors.append(f"Datenbank nicht lesbar: {e}")
    return {"ok": not errors, "errors": errors, "blocks": blocks, "genesis": genesis,
            "same_chain": genesis is not None and genesis == cur.get("genesis_hash"),
            "contents": contents, "creator": NODE_KEY_FILE in contents,
            "has_onion": ONION_DIR in contents, "created": src.stat().st_mtime if src.exists() else None}


def _aside(p: Path, stamp: str) -> Path:
    n = 1
    while True:  # -2, -3 ... if restored twice within the same second
        old = p.with_name(f"{p.name}.before-restore-{stamp}" + (f"-{n}" if n > 1 else ""))
        if not old.exists():
            return old
        n += 1


def _write_json(path: Path, cfg: dict) -> None:
    # written directly: dd.write_config would take the node.json file lock again while we hold it
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def restore(dd: DataDir, src, restore_onion: bool) -> dict:
    """Replace the data folder's chain, wallets, node.json, ots/certs/notary (and tor/hs, D2) with the backup's.
    Old data is renamed to <name>.before-restore-<stamp>, never deleted; on any error it is moved back.
    The network is off afterwards (network_enabled=False)."""
    src = Path(src)
    rep = check(src, dd)
    if not rep["ok"]:
        raise RestoreError("Backup ungültig, nicht wiederhergestellt: " + "; ".join(rep["errors"]))
    onion = restore_onion and rep["creator"] and rep["has_onion"]  # D2: onion identity only from a creator backup
    names = [n for n in rep["contents"] if n != CONFIG_FILE and (n != ONION_DIR or onion)]
    if src.is_dir() and (src / CONFIG_FILE).exists():
        cfg = json.loads((src / CONFIG_FILE).read_text(encoding="utf-8"))
    else:
        cfg = dd.config()
    cfg.update(genesis_hash=rep["genesis"], network_enabled=False)
    # SQLite rollback journal belongs to the old DB: set it aside together with it
    # a folder backup replaces the whole set: an old node.wallet etc. not in the backup must not stay behind
    keep = [n for n in BACKUP_FILES + BACKUP_DIRS if n != ONION_DIR or onion] if src.is_dir() else names + [CONFIG_FILE]
    aside = keep + [DB_FILE + "-journal"]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    moved, created = [], []
    lock = filelock.locked(dd.config_path, timeout=10) if filelock else contextlib.nullcontext()
    with _CONFIG_LOCK, lock:
        try:
            for n in aside:
                p = dd.root / n
                if p.exists():
                    old = _aside(p, stamp)
                    try:
                        p.rename(old)
                    except PermissionError:
                        raise RestoreError(f"{p} ist gesperrt (noch geöffnet). Schließe zuerst die Datenbank bzw. "
                                           "beende PrivChain und das Netzwerk, dann versuche es erneut.") from None
                    moved.append((p, old))
            dd.root.mkdir(parents=True, exist_ok=True)
            for n in names:
                s, t = src / n if src.is_dir() else src, dd.root / n
                created.append(t)
                if n == DB_FILE:
                    store = SQLiteStorage(s, readonly=True)
                    try:
                        store.backup(t)  # consistent copy even if the backup DB is open elsewhere
                    finally:
                        store.close()
                elif s.is_dir():
                    t.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(s, t)
                else:
                    shutil.copy2(s, t)
            created.append(dd.config_path)
            _write_json(dd.config_path, cfg)
        except BaseException as e:
            for t in created:  # only our fresh copies; the originals come back below
                if t.is_dir():
                    shutil.rmtree(t, ignore_errors=True)
                else:
                    with contextlib.suppress(OSError):
                        t.unlink()
            for p, old in reversed(moved):
                old.rename(p)
            if isinstance(e, (OSError, sqlite3.Error, StorageError)):
                raise RestoreError(f"Wiederherstellung fehlgeschlagen, bisherige Daten unverändert: {e}") from e
            raise
    return {"restored": names + [CONFIG_FILE], "kept_as": [str(old) for _, old in moved],
            "blocks": rep["blocks"], "genesis": rep["genesis"], "onion_restored": onion}
