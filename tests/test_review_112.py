"""1.12 final security review fixes: cosigners malleability, transfer input amounts, OTS CLI over the network,
frozen consensus KDF, relay retry for peer-state rejections, notary lookup per version."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import anchor, cli, crypto, notary, tokens
from privchain import tx as txm
from privchain.chain import ValidationError
from privchain.node import DataDir
from tests.helpers import FAST_KDF
from tests.test_privacy_112 import NodeFixture, fake_socks
from tests.test_txv2_112 import KdfFixture


class CosignersMalleabilityTest(KdfFixture, unittest.TestCase):
    def test_null_cosigners_rejected(self):
        t = txm.create(crypto.SigningKey(), "data", {"text": "x"}, chain=self.chain.chain_id)
        with self.assertRaisesRegex(txm.TxError, "cosigners"):
            txm.validate(dict(t, cosigners=None))  # same id, different bytes: must not be valid
        with self.assertRaisesRegex(txm.TxError, "cosigners"):
            txm.validate(dict(t, cosigners=[]))


class TransferAmountsTest(KdfFixture, unittest.TestCase):
    def test_payment_to_an_input_cannot_invalidate_a_pending_transfer(self):
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 1000)
        attacker = crypto.SigningKey()
        self.chain.produce_block(self.authority)
        tokens.send(self.chain, self.wallet, "PUNKT", txm.address(attacker.public_hex), 10)
        self.chain.produce_block(self.authority)
        honest = self.store.get_tx(tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(self.wallet), 5)[0])[0]
        victim = honest["payload"]["inputs"][0]["from"]
        self.store.mempool_remove(honest["id"])
        # the attacker sees the pending transfer and drops 1 unit on its input address first
        self.chain.submit(txm.create(attacker, "transfer", {"token": "PUNKT",
                                                            "inputs": [{"from": txm.address(attacker.public_hex), "amount": 10}],
                                                            "outputs": [{"to": victim, "amount": 10}]},
                                     chain=self.chain.chain_id))
        self.chain.produce_block(self.authority)
        self.chain.submit(honest)  # still valid: it declares what it spends
        self.chain.produce_block(self.authority)
        self.assertEqual(self.chain.validate_chain()["ok"], True)
        self.assertEqual(tokens.balances(self.store, self.wallet)[0]["confirmed"], 1000)  # 990 + 10 received
        self.assertTrue(all(set(i) == {"from", "amount"} for i in honest["payload"]["inputs"]))


class AnchorCliTest(unittest.TestCase):
    def test_anchor_refused_while_network_is_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            dd, f = DataDir(Path(tmp) / "data"), Path(tmp) / "a.txt"
            f.write_text("x", encoding="utf-8")
            dd.root.mkdir()
            dd.update_config(network_enabled=True)
            with mock.patch.object(anchor, "stamp") as stamp, mock.patch("sys.stderr"):
                self.assertNotEqual(cli.main(["--data-dir", str(dd.root), "anchor", str(f)]), 0)
            stamp.assert_not_called()  # no direct connection to the calendars


class ConsensusKdfTest(unittest.TestCase):
    def test_rule_does_not_follow_mutable_default(self):
        box = crypto.seal("passphrase1", b"x", txm.PAYLOAD_AAD, FAST_KDF)
        with mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF):  # e.g. a test or plugin changing the default
            with self.assertRaisesRegex(txm.TxError, "Standardwerten"):
                txm._validate_data({"sealed": box}, 2)
        box["kdf"].update(t=3, m=65536, p=4)
        txm._validate_data({"sealed": box}, 2)
        self.assertEqual(txm.CONSENSUS_KDF, {"t": 3, "m": 65536, "p": 4})


class RelayRetryTest(NodeFixture):
    def test_peer_state_rejections_are_retried(self):
        log = []
        answers = [(400, '{"error": "Guthaben reicht nicht: pc1x hat 0 PUNKT"}'.encode()),
                   (409, b'{"error": "Noch keine Blockchain."}'),
                   (400, '{"error": "Transaktion gehört zu einer anderen Blockchain."}'.encode())]
        with fake_socks(answers, log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 0)
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 2)  # peer caught up: the two state rejections
        with fake_socks([], log):
            self.assertEqual(self.net.relay.relay_once(delay=0), 0)
        self.assertEqual(len(log), 5)                                # the foreign-chain tx is never resent


class NotaryLookupVersionTest(KdfFixture, unittest.TestCase):
    def test_bare_hash_matches_v1_only_and_commit_v2_only(self):
        file_sha = hashlib.sha256(b"Vertrag").hexdigest()
        t2, salt = notary.notarize(self.chain, crypto.SigningKey(), file_sha, self.dir / "salts")
        commit = t2["payload"]["commit"]
        # a v1 record whose bare hash equals the v2 commit
        t1 = txm.create(crypto.SigningKey(), "notary", {"sha256": commit})
        self.chain.submit(t1)
        self.chain.produce_block(self.authority)
        self.assertEqual([t["id"] for t, _ in notary.lookup(self.store, self.dir / "salts", file_sha)], [t2["id"]])
        self.assertEqual([t["id"] for t, _ in notary.lookup(self.store, self.dir / "none", commit)], [t1["id"]])


if __name__ == "__main__":
    unittest.main()


class AnchorStoreWindowsLockTest(unittest.TestCase):
    # Windows: reading a proof while the background refresh replaces it raised PermissionError (GET /api/anchors → 500)
    def test_locked_proof_is_retried(self):
        import tempfile
        from pathlib import Path
        from privchain import anchor
        with tempfile.TemporaryDirectory() as d:
            store = anchor.AnchorStore(Path(d))
            p = store.path("a" * 64)
            p.write_bytes(b"x")
            real, calls = Path.read_bytes, []

            def flaky(self):
                calls.append(1)
                if len(calls) == 1:
                    raise PermissionError(32, "in use")
                return real(self)
            with mock.patch.object(Path, "read_bytes", flaky), mock.patch.object(anchor.time, "sleep"):
                self.assertEqual(store.get("a" * 64), b"x")
            self.assertEqual(len(calls), 2)
