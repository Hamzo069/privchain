"""1.12: transaction format v2 (chain binding, cert fingerprint with issuer key, salted notarization,
multi-input transfer without change label), compatibility with 1.11 (v1) chains, tie fork."""
import hashlib
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import certs, cli, crypto, notary, p2p, tokens
from privchain import tx as txm
from privchain.chain import Blockchain, ValidationError
from privchain.ledger import Ledger
from privchain.node import DataDir
from privchain.storage import SQLiteStorage
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF, ChainFixture

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "chain_1_11.json").read_text(encoding="utf-8"))


class KdfFixture(ChainFixture):
    def setUp(self):
        super().setUp()
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.wallet = Wallet.create(self.dir / "w", "password1")

    def tearDown(self):
        self._kdf.stop()
        super().tearDown()


class ReplayTest(KdfFixture, unittest.TestCase):
    def test_tx_cannot_be_replayed_onto_another_chain(self):
        other_store = SQLiteStorage(self.dir / "other.db")
        other_auth = crypto.SigningKey()
        other = Blockchain.initialize(other_store, other_auth)
        try:
            t = txm.create(crypto.SigningKey(), "data", {"text": "nur für Kette A"}, chain=self.chain.chain_id)
            self.assertEqual((t["version"], t["chain"]), (2, self.chain.chain_id))
            with self.assertRaisesRegex(ValidationError, "anderen Blockchain"):
                other.submit(t)
            self.chain.submit(t)
            b = self.chain.produce_block(self.authority)
            with self.assertRaisesRegex(ValidationError, "anderen Blockchain"):  # a block carrying it is refused
                other.accept_block(dict(b, header=dict(b["header"], prev_hash=other_store.get_block(0)["hash"])))
            # smuggled directly into the foreign mempool: the block producer drops it
            other_store.mempool_add(t)
            self.assertEqual(other.produce_block(other_auth)["header"]["tx_count"], 0)
        finally:
            other_store.close()

    def test_v1_signature_never_verifies_as_v2(self):
        t = txm.create(crypto.SigningKey(), "data", {"text": "x"})
        forged = dict(t, version=2, chain=self.chain.chain_id)
        forged["id"] = txm.tx_id(forged)
        with self.assertRaisesRegex(txm.TxError, "Signatur"):
            txm.validate(forged)


class CertFrontRunningTest(KdfFixture, unittest.TestCase):
    def test_copied_fingerprint_does_not_block_the_issuer(self):
        doc = certs.issue(self.chain, self.wallet, self.dir / "certs", "Schule", "Kurs", "Max Muster")
        honest = self.store.mempool()[0]
        self.store.mempool_remove(honest["id"])
        # an attacker sees the pending tx and gets the same fingerprint into a block first, under its own key
        attacker = txm.create(crypto.SigningKey(), "cert_issue", dict(honest["payload"]), chain=self.chain.chain_id)
        self.chain.submit(attacker)
        self.chain.produce_block(self.authority)
        self.chain.submit(honest)  # the honest broadcast arrives late – still accepted
        self.chain.produce_block(self.authority)
        r = certs.verify(self.store, doc)
        self.assertEqual((r["status"], r["issuer"], r["tx"], r["version"]), ("valid", doc["issuer_address"], doc["tx"], 2))
        self.assertTrue(self.chain.validate_chain()["ok"])


class NotaryGuessTest(KdfFixture, unittest.TestCase):
    def test_known_file_cannot_be_confirmed_from_chain_data(self):
        form = hashlib.sha256(b"Antrag auf Elterngeld, Formular 2026").hexdigest()  # a public, guessable document
        t, salt = notary.notarize(self.chain, crypto.SigningKey(), form, self.dir / "salts")
        self.chain.produce_block(self.authority)
        raw = json.dumps([b for _, _, b in self.store.iter_blocks()])
        self.assertNotIn(form, raw)
        self.assertEqual(self.store.find_digest(form), [])
        self.assertEqual(notary.lookup(self.store, self.dir / "elsewhere", form), [])  # another node, no salt
        self.assertEqual([(x["id"], h) for x, h in notary.lookup(self.store, self.dir / "elsewhere", form, salt)],
                         [(t["id"], 1)])                                                   # with the salt from the proof
        self.assertEqual(len(notary.lookup(self.store, self.dir / "salts", form)), 1)     # issuing node: file alone
        self.assertEqual(len(salt), 32)
        proof = notary.proof_json(form, salt, t["id"], self.chain.chain_id)
        self.assertEqual(proof["format"], "privchain-notary-proof")


class TransferV2Test(KdfFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 1000)
        self.chain.produce_block(self.authority)

    def test_no_change_field_and_random_order(self):
        other = Wallet.create(self.dir / "o", "password1")
        first = set()
        for i in range(16):
            to = tokens.receive_address(other)
            t = self.store.get_tx(tokens.send(self.chain, self.wallet, "PUNKT", to, 1)[0])[0]
            self.assertEqual((t["version"], set(t["payload"])), (2, {"token", "inputs", "outputs"}))
            self.assertEqual(sum(o["amount"] for o in t["payload"]["outputs"]), 1000 - i)  # input spent in full
            first.add(t["payload"]["outputs"][0]["to"] == to)
            self.chain.produce_block(self.authority)
        self.assertEqual(first, {True, False})  # recipient is not always the first output (p of failing = 2^-15)

    def test_multi_input_full_spend_and_signers(self):
        other = Wallet.create(self.dir / "o", "password1")
        for amount in (100, 200, 300):
            tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(other), amount)
            self.chain.produce_block(self.authority)
        me = tokens.receive_address(self.wallet)
        t = self.store.get_tx(tokens.send(self.chain, other, "PUNKT", me, 550)[0])[0]
        self.assertEqual((len(t["payload"]["inputs"]), len(t["cosigners"])), (3, 2))
        self.chain.produce_block(self.authority)
        self.assertEqual(tokens.balances(self.store, other)[0]["confirmed"], 50)
        self.assertTrue(self.chain.validate_chain()["ok"])

        led = Ledger.from_store(self.store)
        keys = [k for k in other.keys() if led.balance("PUNKT", k["address"]) > 0]
        src = other.key_for(keys[0]["address"])
        a = txm.address(src.public_hex)

        def transfer(outputs, inputs=((a, 50),), cosign=()):
            return txm.create(src, "transfer", {"token": "PUNKT", "outputs": outputs,
                                                "inputs": [{"from": f, "amount": n} for f, n in inputs]},
                              chain=self.chain.chain_id, cosign=cosign)
        with self.assertRaisesRegex(txm.TxError, "same amount"):              # inputs and outputs must balance
            transfer([{"to": me, "amount": 1}])
        with self.assertRaisesRegex(ValidationError, "Guthaben reicht nicht"):  # more than the input holds
            self.chain.submit(transfer([{"to": me, "amount": 51}], inputs=((a, 51),)))
        with self.assertRaisesRegex(txm.TxError, "Eingangsadressen"):         # an input without its signature
            transfer([{"to": me, "amount": 51}], inputs=((a, 50), (txm.address(crypto.SigningKey().public_hex), 1)))
        with self.assertRaisesRegex(txm.TxError, "overlap"):                  # output back to an input
            transfer([{"to": a, "amount": 50}])
        with self.assertRaises(txm.TxError):                                  # v1 "change" is not v2
            txm.create(src, "transfer", {"token": "PUNKT", "inputs": [{"from": a, "amount": 50}],
                                         "outputs": [{"to": me, "amount": 50}], "change": me},
                       chain=self.chain.chain_id)
        self.chain.submit(transfer([{"to": me, "amount": 50}]))


class AllPathsV2Test(KdfFixture, unittest.TestCase):
    def test_library_paths_create_v2(self):
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 10)
        self.chain.produce_block(self.authority)
        tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(self.wallet), 3)
        doc = certs.issue(self.chain, self.wallet, self.dir / "certs", "Schule", "Kurs", "Max")
        self.chain.produce_block(self.authority)
        certs.revoke(self.chain, self.wallet, doc["tx"])
        notary.notarize(self.chain, crypto.SigningKey(), "ab" * 32, self.dir / "salts")
        self.chain.produce_block(self.authority)
        txs = [t for _, _, b in self.store.iter_blocks() for t in b["txs"]]
        self.assertEqual({t["type"] for t in txs}, {"token_create", "transfer", "cert_issue", "cert_revoke", "notary"})
        self.assertEqual({t["version"] for t in txs}, {2})
        self.assertEqual((doc["version"], doc["issuer_public_key"]), (2, certs.issuer_key(self.wallet).public_hex))

    def test_cli_and_app_paths_create_v2(self):
        from privchain.explorer import WriteApi
        with tempfile.TemporaryDirectory() as tmp:
            data, f = Path(tmp) / "data", Path(tmp) / "vertrag.txt"
            f.write_text("Vertrag", encoding="utf-8")
            env = {cli.ENV_NODE_PW: "node-password", cli.ENV_WALLET_PW: "wallet-password"}
            with mock.patch.dict(os.environ, env):
                for args in (["init"], ["tx", "add", "--text", "hallo"], ["notarize", str(f)], ["block", "create"],
                             ["verify", str(f)]):
                    self.assertEqual(cli.main(["--data-dir", str(data), *args]), 0, args)
            dd = DataDir(data)
            w = WriteApi(dd, Path(tmp) / "backups")
            self.assertIn("id", w.add_tx({"text": "app", "wallet_password": "wallet-password"}))
            r = w.notarize({"sha256": "cd" * 32, "wallet_password": "wallet-password"})
            self.assertEqual((len(r["salt"]), r["proof"]["tx"]), (32, r["id"]))
            s = SQLiteStorage(dd.db)
            try:
                txs = [t for _, _, b in s.iter_blocks() for t in b["txs"]] + s.mempool()
            finally:
                s.close()
            self.assertEqual(len(txs), 4)
            self.assertEqual({t["version"] for t in txs}, {2})


def load_fixture(dd: DataDir) -> Blockchain:
    dd.root.mkdir(parents=True, exist_ok=True)
    s = SQLiteStorage(dd.db)
    chain = Blockchain.from_genesis(s, FIXTURE["blocks"][0])
    for b in FIXTURE["blocks"][1:]:
        chain.accept_block(b)
    dd.update_config(genesis_hash=chain.chain_id)
    return chain


class CompatibilityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.auth = crypto.SigningKey(bytes.fromhex(FIXTURE["authority_key"]))
        self.servers, self.stores = [], []

    def tearDown(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()
        for s in self.stores:
            s.close()
        self._tmp.cleanup()

    def node(self, name) -> tuple[DataDir, Blockchain]:
        dd = DataDir(self.root / name)
        chain = load_fixture(dd)
        self.stores.append(chain.store)
        return dd, chain

    def serve(self, dd) -> p2p.Peer:
        srv = p2p.make_p2p_server(dd, threading.Lock())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.servers.append(srv)
        return p2p.Peer(f"127.0.0.1:{srv.server_address[1]}")

    def test_v1_fixture_chain_validates_and_syncs(self):
        dd, chain = self.node("a")
        self.assertEqual(chain.validate_chain(chain.chain_id), {"ok": True, "blocks_checked": 4, "errors": []})
        doc = FIXTURE["cert_doc"]
        self.assertEqual(certs.verify(chain.store, doc)["status"], "revoked")
        self.assertEqual(len(notary.lookup(chain.store, dd.notary, FIXTURE["notary_sha256"])), 1)
        led = Ledger.from_store(chain.store)
        change = txm.address(crypto.SigningKey(bytes.fromhex(FIXTURE["change_key"])).public_hex)
        self.assertEqual(led.balance("OLD", change), 700)
        b = DataDir(self.root / "b")
        p2p.join(b, self.serve(dd))
        self.assertEqual(p2p.sync(b, threading.Lock(), self.serve(dd))["received"], 3)
        s = SQLiteStorage(b.db)
        self.stores.append(s)
        self.assertTrue(Blockchain(s).validate_chain(chain.chain_id)["ok"])

    def test_mixed_v1_then_v2_chain_validates(self):
        dd, chain = self.node("a")
        change = crypto.SigningKey(bytes.fromhex(FIXTURE["change_key"]))
        payee = crypto.SigningKey(bytes.fromhex(FIXTURE["payee_key"]))
        dest = txm.address(crypto.SigningKey().public_hex)
        both = [{"from": txm.address(change.public_hex), "amount": 700},
                {"from": txm.address(payee.public_hex), "amount": 300}]
        chain.submit(txm.create(change, "transfer", {"token": "OLD", "inputs": both,
                                                     "outputs": [{"to": dest, "amount": 1000}]},
                                chain=chain.chain_id, cosign=[payee]))
        chain.submit(txm.create(crypto.SigningKey(), "data", {"text": "1.11 still sends v1"}))  # v1 in a v2 block
        notary.notarize(chain, crypto.SigningKey(), FIXTURE["notary_sha256"], dd.notary, again=True)  # v1 exists
        b = chain.produce_block(self.auth)
        self.assertEqual(sorted(t["version"] for t in b["txs"]), [1, 2, 2])
        self.assertTrue(chain.validate_chain(chain.chain_id)["ok"])
        self.assertEqual(Ledger.from_store(chain.store).balance("OLD", dest), 1000)
        self.assertEqual(len(notary.lookup(chain.store, dd.notary, FIXTURE["notary_sha256"])), 2)  # v1 + v2

    @unittest.skipUnless(hasattr(p2p, "ForkConflict"), "ForkConflict comes with P5 (p2p.py)")
    def test_tie_fork_is_reported(self):
        a, chain_a = self.node("a")
        b, chain_b = self.node("b")
        chain_a.submit(txm.create(crypto.SigningKey(), "data", {"text": "A"}, chain=chain_a.chain_id))
        chain_a.produce_block(self.auth)
        chain_b.submit(txm.create(crypto.SigningKey(), "data", {"text": "B"}, chain=chain_b.chain_id))
        chain_b.produce_block(self.auth)
        with self.assertRaisesRegex(p2p.ForkConflict, "Abweichende Kette"):
            p2p.sync(b, threading.Lock(), self.serve(a))


if __name__ == "__main__":
    unittest.main()
