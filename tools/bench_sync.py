"""Sync and read-path benchmark (stdlib only, not collected by pytest). Prints one JSON line.

    python tools/bench_sync.py [--txs 10000] [--per-block 20] [--baseline]

Runs against whatever `privchain` is importable, so the same script measures 1.12 (PYTHONPATH=<old checkout>)
and the current tree. --baseline only labels the output. Uses only APIs that 1.12 already had; the cached
read path (Blockchain.validation, storage.integrity_cached) is measured when present.
"""
import argparse
import json
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from privchain import crypto, explorer, node, p2p, storage  # noqa: E402
from privchain import tx as txm  # noqa: E402
from privchain.chain import Blockchain  # noqa: E402
from privchain.storage import SQLiteStorage  # noqa: E402


class FakePeer:
    """In-process peer serving MAX_BATCH blocks per call from the source store, up to `height`."""
    addr = "bench"

    def __init__(self, store, height):
        self.store, self.height = store, height

    def info(self):
        return {"genesis": self.store.get_block(0)["hash"], "height": self.height,
                "tip": self.store.get_block(self.height)["hash"], "protocol": p2p.PROTOCOL}

    def blocks(self, start):
        return [self.store.get_block(h) for h in range(start, min(start + p2p.MAX_BATCH, self.height + 1))]


def timed(fn):
    t = time.perf_counter()
    fn()
    return round(time.perf_counter() - t, 3)


def median_ms(fn, n=20, before=None):
    out = []
    for _ in range(n):
        if before:
            before()
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return round(statistics.median(out), 2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--txs", type=int, default=10_000)
    ap.add_argument("--per-block", type=int, default=20)
    ap.add_argument("--baseline", action="store_true", help="label the result as baseline (run on 1.12)")
    a = ap.parse_args()
    res = {"label": "baseline" if a.baseline else "current", "txs": a.txs}
    with tempfile.TemporaryDirectory() as tmp:
        dd = node.DataDir(Path(tmp) / "src")
        src = SQLiteStorage(dd.db)
        auth, user = crypto.SigningKey(), crypto.SigningKey()
        chain = Blockchain.initialize(src, auth)
        gid = chain.chain_id
        dd.update_config(genesis_hash=gid)

        def add_block(n):
            for _ in range(n):
                chain.submit(txm.create(user, "data", {"text": "bench"}, chain=gid))
            chain.produce_block(auth)

        def build():
            for _ in range(a.txs // a.per_block):
                add_block(a.per_block)
        res["build_s"] = timed(build)
        top = src.height()
        res["blocks"] = top
        res["full_validate_s"] = timed(lambda: Blockchain(src).validate_chain(gid))

        for n in (100, 250, 500):
            if n > top:
                break
            rdd = SimpleDataDir(Path(tmp) / f"replica{n}", gid)
            r = SQLiteStorage(rdd.db)
            Blockchain.from_genesis(r, src.get_block(0))
            r.close()
            res[f"sync_{n}_s"] = timed(lambda: p2p.sync(rdd, threading.Lock(), FakePeer(src, n)))
        if "sync_500_s" in res and "sync_250_s" in res:
            res["sync_500_over_250"] = round(res["sync_500_s"] / res["sync_250_s"], 2)
            res["sync_500_over_full_validate"] = round(res["sync_500_s"] / res["full_validate_s"], 2)

        api = explorer.Api(dd)
        h = src.get_block(top)["hash"]
        res["api_status_ms"] = median_ms(lambda: api.handle("/api/status", {}))
        res["api_validate_ms"] = median_ms(lambda: api.handle("/api/validate", {}), n=5)
        res["api_notary_ms"] = median_ms(lambda: api.handle(f"/api/notary/{h}", {}), n=5)
        if hasattr(Blockchain, "validation"):  # 1.13 read path (explorer wiring lands with P-API)
            ro = SQLiteStorage(dd.db, readonly=True)
            rc = Blockchain(ro)
            res["validation_cached_ms"] = median_ms(lambda: rc.validation(gid))
            res["validation_plus1_ms"] = median_ms(lambda: rc.validation(gid), before=lambda: add_block(1))
            res["integrity_cached_ms"] = median_ms(lambda: storage.integrity_cached(ro))
            res["validate_full_ms"] = median_ms(lambda: rc.validate_chain(gid, full=True), n=3)
            ro.close()
        src.close()
    print(json.dumps(res))


class SimpleDataDir:
    def __init__(self, root, genesis):
        self.db, self._cfg = Path(root) / "chain.db", {"genesis_hash": genesis}

    def config(self):
        return self._cfg


if __name__ == "__main__":
    main()
