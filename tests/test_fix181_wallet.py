"""1.8.1 fixes #1 (recovery finds receive/change keys and the issuer key) and #8 (node key not reachable
with the wallet password alone)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import certs, crypto, node, tokens, wallet
from privchain.chain import Blockchain
from privchain.explorer import WriteApi
from privchain.storage import SQLiteStorage
from privchain.wallet import NODE_PATH, Wallet, seed
from tests.helpers import FAST_KDF


class _Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)  # cleanups run LIFO: stores a test closes via addCleanup go first (Windows locks)
        self.root = Path(self._tmp.name)
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(self.root / "data")
        self.genesis, self.words = node.initialize(self.dd, "nodepass1", "walletpass1")
        self.authority_pub = crypto.derive_key(seed(self.words), NODE_PATH).public_hex

    def tearDown(self):
        self._kdf.stop()


class RecoveryWithTokensTest(_Base):
    def test_token_balance_and_issuer_key_survive_recovery(self):
        store = SQLiteStorage(self.dd.db)
        self.addCleanup(store.close)
        chain = Blockchain(store)
        authority = Wallet.load(self.dd.node_key, "nodepass1").first_key()
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        tokens.create_token(chain, w, "PUNKT", "Punkte", 100)         # issuer sends, holder only receives
        cert = certs.issue(chain, w, self.dd.certs, "Verein", "Kurs", "Max")
        chain.produce_block(authority)
        tokens.send(chain, w, "PUNKT", tokens.receive_address(w), 30)  # own receive address + change
        chain.produce_block(authority)
        tokens.send(chain, w, "PUNKT", tokens.receive_address(w), 10)  # stays in the mempool
        before = tokens.balances(store, w)
        self.assertEqual([(b["confirmed"], b["pending"]) for b in before], [(100, 100)])

        node.recover(self.dd, store, self.words, "newpass12", "newnode12")
        rw = Wallet.load(self.dd.user_wallet, "newpass12")
        self.assertEqual(tokens.balances(store, rw), before)            # receive/change keys found again
        # the certificate issued before recovery can still be revoked (issuer key recovered as "issuer")
        certs.revoke(chain, rw, cert["tx"])
        chain.produce_block(Wallet.load(self.dd.node_key, "newnode12").first_key())
        self.assertEqual(certs.verify(store, cert)["status"], "revoked")


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


class NodeKeyTest(_Base):
    def api(self):
        return WriteApi(self.dd, self.root / "backups")

    def assert_user_wallet_cannot_derive_authority(self):
        """Everything inside user.wallet (decrypted with only its password) must not lead to NODE_PATH."""
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        if getattr(w, "words", None):
            self.assertNotEqual(crypto.derive_key(seed(w.words), NODE_PATH).public_hex, self.authority_pub)
        box = json.loads(self.dd.user_wallet.read_text(encoding="utf-8"))["box"]
        inner = json.loads(crypto.open_sealed("walletpass1", box, wallet.AAD))
        for s in _strings(inner):
            cand = " ".join(s.split())
            if len(cand.split()) in (12, 24):                         # recovery words
                with self.subTest("words"):
                    self.assertNotEqual(crypto.derive_key(seed(cand), NODE_PATH).public_hex, self.authority_pub)
            try:
                raw = bytes.fromhex(s)
            except ValueError:
                continue
            if len(raw) == 64:                                        # BIP-39 seed
                self.assertNotEqual(crypto.derive_key(raw, NODE_PATH).public_hex, self.authority_pub)
            if len(raw) == 32:                                        # a private key
                self.assertNotEqual(crypto.SigningKey(raw).public_hex, self.authority_pub)

    def test_words_show_needs_node_password_on_creator_node(self):
        api = self.api()
        st, r = api.handle("/api/words/show", {"wallet_password": "walletpass1"})
        self.assertEqual(st, 400, r)
        self.assertNotIn("words", r)
        st, r = api.handle("/api/words/show", {"wallet_password": "walletpass1", "node_password": "wrongpass1"})
        self.assertEqual(st, 400, r)
        self.assertNotIn("words", r)
        st, r = api.handle("/api/words/show", {"wallet_password": "walletpass1", "node_password": "nodepass1"})
        self.assertEqual((st, r.get("words")), (200, self.words))

    def test_new_user_wallet_does_not_reveal_authority_key(self):
        self.assert_user_wallet_cannot_derive_authority()
        # user keys still come from the same words (recovery keeps working)
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        self.assertEqual(w.new_key().public_hex, crypto.derive_key(seed(self.words), wallet.user_path(0)).public_hex)

    def test_legacy_creator_wallet_is_migrated_with_both_passwords(self):
        # a 1.4–1.8 user.wallet: the 24 words inside, protected only by the wallet password
        legacy = crypto.seal("walletpass1", json.dumps({"keys": [], "words": self.words, "next": 0}).encode(),
                             wallet.AAD, FAST_KDF)
        self.dd.user_wallet.write_text(json.dumps({"format": wallet.FORMAT, "version": 1, "box": legacy}))
        st, r = self.api().handle("/api/words/show", {"wallet_password": "walletpass1", "node_password": "nodepass1"})
        self.assertEqual((st, r.get("words")), (200, self.words))
        self.assert_user_wallet_cannot_derive_authority()
        st, r = self.api().handle("/api/words/show", {"wallet_password": "walletpass1", "node_password": "nodepass1"})
        self.assertEqual((st, r.get("words")), (200, self.words))      # words still available after migration


class ParticipantWordsTest(unittest.TestCase):
    def test_participant_needs_only_wallet_password(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF):
            dd = node.DataDir(Path(tmp) / "data")
            words = wallet.new_words()
            Wallet.create(dd.user_wallet, "walletpass1", words=words)   # joined node: no node.wallet
            st, r = WriteApi(dd, Path(tmp) / "bk").handle("/api/words/show", {"wallet_password": "walletpass1"})
            self.assertEqual((st, r.get("words")), (200, words))


if __name__ == "__main__":
    unittest.main()
