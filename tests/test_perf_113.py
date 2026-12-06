"""1.13 P-PERF: chain state cache, cheap checks first, cached validation for reads.

Costs are proven by call counters, never by wall time.
"""
import json
import shutil
import sqlite3
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from privchain import block as blk
from privchain import chain as chainmod
from privchain import crypto, p2p, storage
from privchain import tx as txm
from privchain.chain import Blockchain, ValidationError
from privchain.ledger import Ledger
from privchain.serialize import canonical
from privchain.storage import SQLiteStorage
from tests.helpers import ChainFixture

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "chain_1_11.json").read_text(encoding="utf-8"))


class FakePeer:
    """Serves `batch` blocks per call from a source store, up to `height`."""
    addr = "fake"

    def __init__(self, store, height, batch=10):
        self.store, self.height, self.batch = store, height, batch

    def info(self):
        return {"genesis": self.store.get_block(0)["hash"], "height": self.height,
                "tip": self.store.get_block(self.height)["hash"], "protocol": p2p.PROTOCOL}

    def blocks(self, start):
        return [self.store.get_block(h) for h in range(start, min(start + self.batch, self.height + 1))]


class PerfTest(ChainFixture, unittest.TestCase):
    def add_block(self, n=2, chain=None, auth=None):
        chain, auth = chain or self.chain, auth or self.authority
        for i in range(n):
            chain.submit(txm.create(crypto.SigningKey(), "data", {"text": f"t{i}"}, chain=chain.chain_id))
        return chain.produce_block(auth)

    def replica(self, name="replica.db"):
        r = SQLiteStorage(self.dir / name)
        self.addCleanup(r.close)
        Blockchain.from_genesis(r, self.chain.genesis)
        return r, SimpleNamespace(db=self.dir / name, config=lambda: {"genesis_hash": self.chain.chain_id})

    def counting(self, obj, name):
        p = mock.patch.object(obj, name, autospec=True, side_effect=getattr(obj, name))
        self.addCleanup(p.stop)
        return p.start()

    # item 1: sync is linear – one chain replay per batch, never one per block
    def test_sync_replays_chain_once_per_batch_not_per_block(self):
        for _ in range(50):
            self.add_block(2)
        r, dd = self.replica()
        iters = self.counting(SQLiteStorage, "iter_blocks")
        applies = self.counting(Ledger, "apply")
        sigs = self.counting(chainmod.txm, "validate")
        res = p2p.sync(dd, threading.Lock(), FakePeer(self.store, 50, batch=10))
        self.assertEqual(res["received"], 50)
        self.assertLessEqual(iters.call_count, 5 + 1)  # 5 batches (1.12: one full replay per block = 50)
        self.assertLessEqual(applies.call_count, 3 * 100)  # 100 txs; 1.12 replayed all earlier txs per block (~2500)
        self.assertEqual(sigs.call_count, 100)  # every tx signature checked exactly once
        self.assertEqual(Blockchain(r).state().ledger.__dict__, Blockchain(self.store).state().ledger.__dict__)
        self.assertTrue(Blockchain(r).validate_chain(self.chain.chain_id)["ok"])

    def test_sync_batch_keeps_good_blocks_before_a_bad_one(self):
        for _ in range(6):
            self.add_block(1)
        r, dd = self.replica()
        peer = FakePeer(self.store, 6)
        good = peer.blocks

        def blocks(start):
            out = good(start)
            out[4] = dict(out[4], hash="00" * 32)  # 5th block of the batch is forged
            return out
        peer.blocks = blocks
        with self.assertRaises(p2p.PeerError):
            p2p.sync(dd, threading.Lock(), peer)
        self.assertEqual(r.tip(), (4, self.store.block_hash(4)))  # one transaction per batch, 4 good blocks kept
        st = Blockchain(r).state()
        self.assertEqual((st.height, st.tip), r.tip())
        self.assertTrue(Blockchain(r).validate_chain(self.chain.chain_id)["ok"])

    # item 3: a forged block is rejected before any tx signature is verified
    def test_forged_block_fails_before_tx_signatures(self):
        r, _ = self.replica()
        b = self.add_block(5)
        b["header"]["consensus"]["signature"] = "00" * 64
        sigs = self.counting(chainmod.txm, "validate")
        with self.assertRaises(ValidationError):
            Blockchain(r).accept_block(b)
        self.assertEqual(sigs.call_count, 0)  # 1.12: 5 signature checks first

    # item 2 / D4: read requests validate incrementally
    def test_validation_is_incremental(self):
        for _ in range(5):
            self.add_block()
        g = self.chain.chain_id
        self.assertTrue(self.chain.validate_chain(g)["ok"])
        vb = self.counting(chainmod, "validate_block")
        rep = self.chain.validation(g)
        self.assertEqual((rep["ok"], rep["cached"], rep["blocks_checked"], vb.call_count), (True, True, 6, 0))
        self.add_block()
        vb.reset_mock()
        rep = self.chain.validation(g)
        self.assertEqual((rep["ok"], rep["blocks_checked"], vb.call_count), (True, 7, 1))  # only the new block
        self.assertEqual(self.chain.validate_chain(g, full=False)["blocks_checked"], 7)

    def test_tampered_old_block_caught_by_full_check(self):
        for _ in range(3):
            self.add_block()
        g = self.chain.chain_id
        self.assertTrue(self.chain.validation(g)["ok"])
        b1 = self.store.get_block(1)
        b1["txs"][0]["payload"]["text"] = "evil"
        con = sqlite3.connect(self.store.path)
        con.execute("UPDATE blocks SET raw=? WHERE height=1", (canonical(b1).decode(),))
        con.commit()
        con.close()
        self.assertTrue(self.chain.validation(g)["ok"])  # accepted trade-off D4: tip unchanged, not re-read
        full = self.chain.validate_chain(g)
        self.assertFalse(full["ok"])
        self.assertEqual(self.chain.validation(g)["errors"], full["errors"])  # failed full check stays cached
        self.add_block()  # tip changes -> failed report is not extended but re-checked in full
        self.assertFalse(self.chain.validation(g)["ok"])

    # cache invalidation
    def test_state_follows_new_blocks(self):
        st = self.chain.state()
        b = self.add_block()
        self.assertEqual((self.chain.state().height, self.chain.state().tip), (st.height + 1, b["hash"]))
        st.ledger.balances[("X", "y")] = 1  # callers get copies
        st.seen.add("x")
        self.assertNotIn("x", self.chain.state().seen)

    def test_replaced_db_same_height_rebuilds(self):
        self.add_block()
        before = self.chain.state()
        other = SQLiteStorage(self.dir / "other.db")
        oauth = crypto.SigningKey()
        oc = Blockchain.initialize(other, oauth)
        oc.submit(txm.create(oauth, "token_create", {"symbol": "OTH", "name": "Other", "supply": 5,
                                                      "to": txm.address(oauth.public_hex)}, chain=oc.chain_id))
        oc.produce_block(oauth)
        ogid = oc.chain_id
        other.close()
        self.store.close()
        shutil.copyfile(self.dir / "other.db", self.dir / "chain.db")  # same path, same height, other tip
        self.store = SQLiteStorage(self.dir / "chain.db")
        st = Blockchain(self.store).state()
        self.assertEqual(st.height, before.height)
        self.assertNotEqual(st.tip, before.tip)
        self.assertEqual(st.genesis, ogid)
        self.assertIn("OTH", Ledger.from_store(self.store).tokens)

    def test_fork_conflict_tie_leaves_cache_consistent(self):
        r, dd = self.replica()
        rc = Blockchain(r)
        mine = self.add_block()
        # replica gets a different block 1 (same parent, other txs) -> same height, different tip
        p2p.sync(dd, threading.Lock(), FakePeer(self.store, 0))
        warm = rc.state()
        other = Blockchain(SQLiteStorage(self.dir / "fork.db"))
        self.addCleanup(other.store.close)
        Blockchain.from_genesis(other.store, self.chain.genesis)
        other.store.mempool_add(txm.create(crypto.SigningKey(), "data", {"text": "fork"}, chain=self.chain.chain_id))
        fork = other.produce_block(self.authority)
        rc.accept_block(fork)
        self.assertEqual(rc.state().tip, fork["hash"])  # new block on top of the warm entry
        self.assertNotEqual(fork["hash"], mine["hash"])
        with self.assertRaises(p2p.ForkConflict):  # tie: same height, other tip, no reorg
            p2p.sync(dd, threading.Lock(), FakePeer(self.store, 1))
        self.add_block()
        with self.assertRaises(p2p.ForkConflict):  # peer ahead on another branch
            p2p.sync(dd, threading.Lock(), FakePeer(self.store, 2))
        st = rc.state()
        self.assertEqual((st.height, st.tip), r.tip())
        self.assertEqual(st.seen, warm.seen | {t["id"] for t in fork["txs"]})

    # a stale state passed by a caller is refreshed from the DB, never trusted
    def test_stale_state_refreshed(self):
        b1, b2 = self.add_block(), self.add_block()
        r, _ = self.replica()
        rc = Blockchain(r)
        rst = rc.state()
        rc.accept_block(b1)  # another writer advances the DB; rst still points at genesis
        rc.accept_block(b2, rst)
        self.assertEqual((rst.height, rst.tip), (2, b2["hash"]))
        self.assertEqual(r.tip(), (2, b2["hash"]))

    def test_integrity_cached(self):
        calls = self.counting(SQLiteStorage, "integrity_check")
        now = [1000.0]
        with mock.patch.object(storage.time, "monotonic", lambda: now[0]):
            self.assertEqual(storage.integrity_cached(self.store), "ok")
            self.assertEqual(storage.integrity_cached(self.store), "ok")
            self.add_block()
            storage.integrity_cached(self.store)
            self.assertEqual(calls.call_count, 1)  # tip changed, but within INTEGRITY_TTL
            now[0] += storage.INTEGRITY_TTL
            storage.integrity_cached(self.store)
            self.assertEqual(calls.call_count, 2)
            storage.integrity_cached(self.store, refresh=True)   # "Vollständig prüfen" updates the cache
            self.assertEqual(calls.call_count, 3)
            storage.integrity_cached(self.store)
            self.assertEqual(calls.call_count, 3)


class FormatUnchangedTest(ChainFixture, unittest.TestCase):
    """Hard rule: tx/block bytes and hashes are those of 1.11/1.12."""

    def test_fixture_chain_bytes_and_hashes_identical(self):
        blocks = FIXTURE["blocks"]
        r = SQLiteStorage(self.dir / "fixture.db")
        self.addCleanup(r.close)
        chain = Blockchain.from_genesis(r, blocks[0])
        st = chain.state()
        for b in blocks[1:]:
            chain.accept_block(b, st)  # new code path, same validation
        for b in blocks:
            self.assertEqual(blk.header_hash(b["header"]), b["hash"])
            for t in b["txs"]:
                self.assertEqual(txm.tx_id(t), t["id"])
            raw = r.db.execute("SELECT raw FROM blocks WHERE height=?", (b["header"]["height"],)).fetchone()[0]
            self.assertEqual(raw.encode(), canonical(b))
        self.assertEqual(r.tip(), (len(blocks) - 1, blocks[-1]["hash"]))
        self.assertTrue(chain.validate_chain(blocks[0]["hash"])["ok"])

    def test_new_block_format_unchanged(self):
        self.chain.submit(txm.create(self.authority, "data", {"text": "x"}, chain=self.chain.chain_id))
        b = self.chain.produce_block(self.authority)
        self.assertEqual(set(b), {"header", "hash", "txs"})
        self.assertEqual(set(b["header"]), blk.HEADER_FIELDS)
        self.assertEqual(blk.header_hash(b["header"]), b["hash"])
        self.assertEqual(self.store.get_block(1), json.loads(canonical(b)))


if __name__ == "__main__":
    unittest.main()
