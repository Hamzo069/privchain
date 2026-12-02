import tempfile
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node
from privchain import tx as txm
from privchain.chain import Blockchain
from privchain.storage import SQLiteStorage
from privchain.wallet import NODE_PATH, Wallet, WalletError, check_words, new_words, seed, user_path
from tests.helpers import FAST_KDF


class Slip10Test(unittest.TestCase):
    def test_official_vectors(self):
        """SLIP-0010 test vector 1 for ed25519 (seed 000102…0f)."""
        s = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        self.assertEqual(crypto.derive_key(s, ()).raw().hex(),
                         "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7")
        self.assertEqual(crypto.derive_key(s, (0,)).raw().hex(),
                         "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3")

    def test_bip39_vector(self):
        words = "abandon " * 11 + "about"
        from mnemonic import Mnemonic
        self.assertTrue(Mnemonic.to_seed(check_words(words), "TREZOR").hex().startswith("c55257c360c07c72029aebc1b53c05ed"))
        with self.assertRaises(WalletError):
            check_words("abandon " * 12)  # bad checksum


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.dd = node.DataDir(Path(self._tmp.name))

    def tearDown(self):
        self._kdf.stop()
        self._tmp.cleanup()

    def test_wallet_derivation_and_legacy(self):
        words = new_words()
        w = Wallet.create(self.dd.root / "w", "password1", words=words)
        k0, k1 = w.new_key(), w.new_key()
        self.assertEqual(k0.public_hex, crypto.derive_key(seed(words), user_path(0)).public_hex)
        self.assertEqual(k1.public_hex, crypto.derive_key(seed(words), user_path(1)).public_hex)
        w2 = Wallet.load(self.dd.root / "w", "password1")
        self.assertEqual(w2.words, words)
        self.assertEqual(w2.new_key().public_hex, crypto.derive_key(seed(words), user_path(2)).public_hex)
        legacy = Wallet.create(self.dd.root / "l", "password1")     # 1.0–1.3 style: random keys
        a, b = legacy.new_key(), legacy.new_key()
        self.assertIsNone(legacy.words)
        legacy.set_words(words)
        self.assertEqual(legacy.new_key().public_hex, crypto.derive_key(seed(words), user_path(0)).public_hex)
        with self.assertRaises(WalletError):
            legacy.set_words(words)
        self.assertNotIn(words.split()[0] + " " + words.split()[1], (self.dd.root / "w").read_text())  # encrypted

    def test_initialize_and_recover(self):
        genesis, words = node.initialize(self.dd, "nodepass1", "walletpass1")
        store = SQLiteStorage(self.dd.db)
        chain = Blockchain(store)
        self.assertEqual(chain.genesis["header"]["extra"]["authorities"],
                         [crypto.derive_key(seed(words), NODE_PATH).public_hex])
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        for _ in range(3):
            chain.submit(txm.create(w.new_key(), "data", {"text": "x"}))
        chain.produce_block(Wallet.load(self.dd.node_key, "nodepass1").first_key())
        res = node.recover(self.dd, store, words, "newpass12", "newnode12")
        self.assertEqual(res, {"keys_recovered": 3, "node_key_recovered": True})
        rw = Wallet.load(self.dd.user_wallet, "newpass12")
        self.assertEqual(len(rw.keys()), 3)
        self.assertEqual(rw.new_key().public_hex, crypto.derive_key(seed(words), user_path(3)).public_hex)  # no reuse
        self.assertEqual(len(list(self.dd.root.glob("*.before-recovery-*"))), 2)
        with self.assertRaises(WalletError):
            node.recover(self.dd, store, words, "short")
        store.close()

    def test_creator_user_wallet_cannot_derive_node_key(self):
        _, words = node.initialize(self.dd, "nodepass1", "walletpass1")
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        self.assertIsNone(w.words)
        self.assertEqual(Wallet.load(self.dd.node_key, "nodepass1").words, words)
        self.assertEqual(w.new_key().public_hex, crypto.derive_key(seed(words), user_path(0)).public_hex)
        with self.assertRaises(WalletError):
            w.set_words(new_words())  # branch counts as recovery words

    def test_recover_receive_only_keys_and_issuer(self):
        from privchain import certs, tokens
        _, words = node.initialize(self.dd, "nodepass1", "walletpass1")
        store = SQLiteStorage(self.dd.db)
        chain = Blockchain(store)
        w = Wallet.load(self.dd.user_wallet, "walletpass1")
        tokens.create_token(chain, w, "PKT", "Punkte", 1000)   # keys 0 (issuer, sender) and 1 (holder, receive only)
        tokens.send(chain, w, "PKT", tokens.receive_address(w), 100)  # 2: to, 3: change (key 1 is sender)
        doc = certs.issue(chain, w, self.dd.certs, "Me", "Kurs", "Max")          # 4: issuer
        chain.produce_block(Wallet.load(self.dd.node_key, "nodepass1").first_key())
        before = tokens.balances(store, w)
        node.recover(self.dd, store, words, "newpass12", "newnode12")
        rw = Wallet.load(self.dd.user_wallet, "newpass12")
        self.assertEqual(len(rw.keys()), 5)
        self.assertEqual(tokens.balances(store, rw), before)
        self.assertIsNone(rw.words)  # creator: words only in node.wallet
        self.assertEqual(Wallet.load(self.dd.node_key, "newnode12").words, words)
        self.assertEqual(certs.issuer_key(rw).public_hex, store.get_tx(doc["tx"])[0]["sender"])
        certs.revoke(chain, rw, doc["tx"])  # old certificate can still be revoked
        store.close()

    def test_legacy_chain_node_key_not_recoverable(self):
        authority = crypto.SigningKey()  # chain created by 1.0–1.3 (random authority)
        store = SQLiteStorage(self.dd.db)
        Blockchain.initialize(store, authority)
        words = new_words()
        self.assertEqual(node.recover(self.dd, store, words, "newpass12"), {"keys_recovered": 0, "node_key_recovered": False})
        self.assertFalse(self.dd.node_key.exists())
        store.close()


if __name__ == "__main__":
    unittest.main()
