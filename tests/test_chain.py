import json
import sqlite3
import unittest
from unittest import mock

from privchain import block as blk, crypto, tx as txm
from privchain.chain import Blockchain, ValidationError, make_genesis
from privchain.serialize import SerializationError, canonical
from privchain.storage import SQLiteStorage
from tests.helpers import FAST_KDF, ChainFixture


class SerializationTest(unittest.TestCase):
    def test_deterministic(self):
        self.assertEqual(canonical({"b": 1, "a": [1, "ä"]}), canonical({"a": [1, "ä"], "b": 1}))

    def test_rejects_floats(self):
        with self.assertRaises(SerializationError):
            canonical({"a": 1.5})


class MerkleTest(unittest.TestCase):
    def test_properties(self):
        ids = [crypto.sha256(bytes([i])).hex() for i in range(5)]
        self.assertEqual(blk.merkle_root(ids), blk.merkle_root(list(ids)))
        self.assertNotEqual(blk.merkle_root(ids), blk.merkle_root(ids[::-1]))
        self.assertNotEqual(blk.merkle_root(ids), blk.merkle_root(ids[:4]))
        # duplicate-last-leaf ambiguity (CVE-2012-2459) must not exist
        self.assertNotEqual(blk.merkle_root(ids[:3]), blk.merkle_root(ids[:3] + ids[2:3]))
        self.assertEqual(len(blk.merkle_root([])), 64)


class TransactionTest(unittest.TestCase):
    def test_create_and_validate(self):
        t = txm.create(crypto.SigningKey(), "data", {"text": "hello"})
        txm.validate(t)
        self.assertTrue(txm.signature_valid(t))

    def test_tampering_detected(self):
        t = txm.create(crypto.SigningKey(), "data", {"text": "hello"})
        for field, value in [("payload", {"text": "evil"}), ("timestamp", 1), ("sender", crypto.SigningKey().public_hex)]:
            bad = dict(t, **{field: value})
            with self.assertRaises(txm.TxError):
                txm.validate(bad)
        bad = dict(t, payload={"text": "evil"})
        bad["id"] = txm.tx_id(bad)  # attacker recomputes id – signature still fails
        with self.assertRaisesRegex(txm.TxError, "Signatur"):
            txm.validate(bad)

    def test_rejects_bad_input(self):
        k = crypto.SigningKey()
        for tp, payload in [("nope", {"text": "x"}), ("data", {"text": ""}), ("data", {"text": "x" * 5000}),
                            ("data", {"text": "x", "name": "Max"}), ("data", "str")]:
            with self.assertRaises(txm.TxError):
                txm.create(k, tp, payload)
        t = txm.create(k, "data", {"text": "x"})
        with self.assertRaises(txm.TxError):
            txm.validate(dict(t, extra_field=1))

    def test_encrypted_payload(self):
        # chain payloads open only with the standard KDF (strict); tests make that standard fast
        mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF).start(); self.addCleanup(mock.patch.stopall)
        payload = {"sealed": crypto.seal("passphrase", "geheim".encode(), txm.PAYLOAD_AAD, FAST_KDF)}
        t = txm.create(crypto.SigningKey(), "data", payload)
        self.assertNotIn("geheim", json.dumps(t))
        self.assertEqual(txm.open_text("passphrase", t["payload"]), "geheim")

    def test_unique_ids(self):
        k = crypto.SigningKey()
        self.assertNotEqual(txm.create(k, "data", {"text": "a"})["id"], txm.create(k, "data", {"text": "a"})["id"])


class ChainTest(ChainFixture, unittest.TestCase):
    def add_block(self, *texts):
        for text in texts:
            self.chain.submit(txm.create(crypto.SigningKey(), "data", {"text": text}))
        return self.chain.produce_block(self.authority)

    def test_genesis(self):
        g = self.chain.genesis
        self.assertEqual(g["header"]["height"], 0)
        self.assertEqual(g["header"]["prev_hash"], blk.ZERO_HASH)
        self.assertEqual(g["header"]["extra"]["authorities"], [self.authority.public_hex])
        self.assertTrue(self.chain.validate_chain(g["hash"])["ok"])

    def test_blocks_link_and_validate(self):
        b1 = self.add_block("a", "b")
        b2 = self.add_block("c")
        b3 = self.add_block()  # empty blocks are allowed
        self.assertEqual(b2["header"]["prev_hash"], b1["hash"])
        self.assertEqual(b3["header"]["height"], 3)
        self.assertEqual(self.store.tx_count(), 3)
        self.assertEqual(self.store.mempool_count(), 0)
        rep = self.chain.validate_chain(self.chain.genesis["hash"])
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["blocks_checked"], 4)

    def test_duplicate_tx_rejected(self):
        t = txm.create(crypto.SigningKey(), "data", {"text": "x"})
        self.chain.submit(t)
        with self.assertRaises(ValidationError):
            self.chain.submit(t)
        self.chain.produce_block(self.authority)
        with self.assertRaises(ValidationError):
            self.chain.submit(t)

    def test_foreign_authority_cannot_produce(self):
        with self.assertRaises(Exception):
            self.chain.produce_block(crypto.SigningKey())

    def _tamper(self, height, mutate, column="raw"):
        con = sqlite3.connect(self.store.path)
        raw = con.execute("SELECT raw FROM blocks WHERE height=?", (height,)).fetchone()[0]
        b = json.loads(raw)
        mutate(b)
        con.execute(f"UPDATE blocks SET {column}=? WHERE height=?", (json.dumps(b), height))
        con.commit()
        con.close()
        return self.chain.validate_chain(self.chain.genesis["hash"] if height else None)

    def test_tamper_detection(self):
        self.add_block("one", "two")
        self.add_block("three")
        cases = {
            "payload": lambda b: b["txs"][0]["payload"].update(text="evil"),
            "timestamp": lambda b: b["header"].update(timestamp=b["header"]["timestamp"] + 1),
            "remove tx": lambda b: (b["txs"].pop(), b["header"].update(tx_count=1)),
            "merkle": lambda b: b["header"].update(merkle_root="00" * 32),
            "hash": lambda b: b.update(hash="11" * 32),
            "signature": lambda b: b["header"]["consensus"].update(signature="00" * 64),
        }
        for name, mutate in cases.items():
            with self.subTest(name):
                good = self.store.get_block(1)
                rep = self._tamper(1, mutate)
                self.assertFalse(rep["ok"], name)
                con = sqlite3.connect(self.store.path)
                con.execute("UPDATE blocks SET raw=? WHERE height=1", (canonical(good).decode(),))
                con.commit()
                con.close()
                self.assertTrue(self.chain.validate_chain()["ok"])

    def test_resigned_tamper_still_breaks_link(self):
        """Attacker who has the authority key and rewrites block 1 breaks block 2's prev_hash."""
        self.add_block("one")
        self.add_block("two")
        b1 = self.store.get_block(1)
        b1["txs"][0] = txm.create(crypto.SigningKey(), "data", {"text": "forged"})
        b1["header"]["merkle_root"] = blk.merkle_root([t["id"] for t in b1["txs"]])
        b1["header"]["consensus"].pop("signature")
        b1["hash"] = blk.header_hash(b1["header"])
        b1["header"]["consensus"]["signature"] = self.authority.sign(bytes.fromhex(b1["hash"]))
        con = sqlite3.connect(self.store.path)
        con.execute("UPDATE blocks SET raw=?, hash=? WHERE height=1", (canonical(b1).decode(), b1["hash"]))
        con.commit()
        con.close()
        rep = self.chain.validate_chain()
        self.assertFalse(rep["ok"])
        self.assertIn("prev_hash", rep["errors"][0])

    def test_replaced_chain_detected_by_pinned_genesis(self):
        pinned = self.chain.genesis["hash"]
        other = SQLiteStorage(self.dir / "other.db")
        Blockchain.initialize(other, crypto.SigningKey())
        rep = Blockchain(other).validate_chain(pinned)
        other.close()
        self.assertFalse(rep["ok"])
        self.assertIn("festgelegten Genesis-Hash", rep["errors"][0])

    def test_future_block_rejected(self):
        g = make_genesis(self.authority, timestamp=10**12)
        from privchain.chain import consensus_from_genesis, validate_block
        with self.assertRaises(ValidationError):
            validate_block(g, None, consensus_from_genesis(g))

    def test_backup_restore_and_readonly(self):
        self.add_block("x")
        dest = self.store.backup(self.dir / "b" / "chain.db")
        ro = SQLiteStorage(dest, readonly=True)
        self.assertTrue(Blockchain(ro).validate_chain()["ok"])
        with self.assertRaises(sqlite3.OperationalError):
            ro.db.execute("DELETE FROM blocks")
        ro.close()
        with self.assertRaises(Exception):
            self.store.backup(dest)  # no overwrite

    def test_migrations_idempotent(self):
        from privchain.storage import SCHEMA_VERSION
        self.store.migrate()
        self.assertEqual(self.store.schema_version(), SCHEMA_VERSION)
        self.assertEqual(self.store.integrity_check(), "ok")

    def test_migrate_v1_database(self):
        """A chain created by 1.1.x (schema 1) opens read-only and migrates on the next write open."""
        import privchain.storage as st
        self.add_block("old")
        path = self.dir / "v1.db"
        with mock.patch.object(st, "MIGRATIONS", st.MIGRATIONS[:1]), mock.patch.object(st, "SCHEMA_VERSION", 1):
            old = SQLiteStorage(path)
            for _, _, b in self.store.iter_blocks():
                old.append_block(b)
            old.close()
        ro = SQLiteStorage(path, readonly=True)
        self.assertEqual(ro.schema_version(), 1)
        self.assertTrue(Blockchain(ro).validate_chain()["ok"])
        ro.close()
        rw = SQLiteStorage(path)
        self.assertEqual(rw.schema_version(), st.SCHEMA_VERSION)
        Blockchain(rw).submit(txm.create(crypto.SigningKey(), "notary", {"sha256": "ab" * 32}))
        Blockchain(rw).produce_block(self.authority)
        self.assertEqual(len(rw.find_digest("ab" * 32)), 1)
        self.assertTrue(Blockchain(rw).validate_chain()["ok"])
        rw.close()

    def test_notary(self):
        h = crypto.sha256(b"file").hex()
        with self.assertRaises(txm.TxError):
            txm.create(crypto.SigningKey(), "notary", {"sha256": h, "name": "vertrag.pdf"})  # no file names
        with self.assertRaises(txm.TxError):
            txm.create(crypto.SigningKey(), "notary", {"sha256": h.upper()})
        self.chain.submit(txm.create(crypto.SigningKey(), "notary", {"sha256": h}))
        self.assertEqual([x[1] for x in self.store.find_digest(h)], [None])  # pending
        self.chain.produce_block(self.authority)
        self.chain.submit(txm.create(crypto.SigningKey(), "notary", {"sha256": h}))
        self.chain.produce_block(self.authority)
        self.assertEqual([x[1] for x in self.store.find_digest(h)], [1, 2])
        self.assertEqual(self.store.find_digest("00" * 32), [])

    def test_tampered_digest_index_cannot_fake_proof(self):
        self.add_block("x")
        tx_id = self.store.get_block(1)["txs"][0]["id"]
        with self.store.db:
            self.store.db.execute("INSERT INTO digests VALUES (?,?)", ("cd" * 32, tx_id))
        self.assertEqual(self.store.find_digest("cd" * 32), [])


if __name__ == "__main__":
    unittest.main()
