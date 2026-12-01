import json
import tempfile
import unittest
from pathlib import Path

from privchain import crypto, tx as txm
from privchain.wallet import Wallet, WalletError
from tests.helpers import FAST_KDF


class CryptoTest(unittest.TestCase):
    def test_sign_verify(self):
        k = crypto.SigningKey()
        sig = k.sign(b"msg")
        self.assertTrue(crypto.verify(k.public_hex, sig, b"msg"))
        self.assertFalse(crypto.verify(k.public_hex, sig, b"other"))
        self.assertFalse(crypto.verify(crypto.SigningKey().public_hex, sig, b"msg"))
        self.assertFalse(crypto.verify("zz", sig, b"msg"))

    def test_key_never_in_repr(self):
        k = crypto.SigningKey()
        self.assertNotIn(k.raw().hex(), repr(k) + str(k) + f"{k}")

    def test_seal_roundtrip_and_wrong_password(self):
        box = crypto.seal("correct horse", b"secret", b"aad", FAST_KDF)
        self.assertEqual(crypto.open_sealed("correct horse", box, b"aad"), b"secret")
        with self.assertRaises(crypto.CryptoError):
            crypto.open_sealed("wrong", box, b"aad")
        with self.assertRaises(crypto.CryptoError):
            crypto.open_sealed("correct horse", box, b"other-aad")

    def test_kdf_limits_reject_dos_params(self):
        with self.assertRaises(crypto.CryptoError):
            crypto.check_kdf_params({"alg": "argon2id", "t": 3, "m": 1 << 30, "p": 1})

    def test_seal_is_randomized(self):
        self.assertNotEqual(crypto.seal("pw", b"x", kdf=FAST_KDF), crypto.seal("pw", b"x", kdf=FAST_KDF))


class WalletTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "w.wallet"

    def tearDown(self):
        self._tmp.cleanup()

    def test_create_load_and_file_reveals_nothing(self):
        w = Wallet.create(self.path, "password123", FAST_KDF)
        k = w.new_key("a")
        raw = self.path.read_text()
        self.assertNotIn(k.raw().hex(), raw)
        self.assertNotIn(k.public_hex, raw)                 # addresses not linkable from the file
        self.assertNotIn(txm.address(k.public_hex), raw)
        w2 = Wallet.load(self.path, "password123")
        self.assertEqual(w2.key_for(txm.address(k.public_hex)).public_hex, k.public_hex)

    def test_wrong_password(self):
        Wallet.create(self.path, "password123", FAST_KDF)
        with self.assertRaises(WalletError):
            Wallet.load(self.path, "nope-nope")

    def test_refuses_overwrite_and_short_password(self):
        Wallet.create(self.path, "password123", FAST_KDF)
        with self.assertRaises(WalletError):
            Wallet.create(self.path, "password123", FAST_KDF)
        with self.assertRaises(WalletError):
            Wallet.create(self.path.with_name("x"), "short", FAST_KDF)

    def test_change_password(self):
        w = Wallet.create(self.path, "password123", FAST_KDF)
        k = w.new_key()
        w.change_password("new-password")
        with self.assertRaises(WalletError):
            Wallet.load(self.path, "password123")
        self.assertEqual(Wallet.load(self.path, "new-password").first_key().public_hex, k.public_hex)

    def test_tampered_wallet_file_rejected(self):
        Wallet.create(self.path, "password123", FAST_KDF).new_key()
        data = json.loads(self.path.read_text())
        ct = data["box"]["cipher"]["ct"]
        data["box"]["cipher"]["ct"] = ("0" if ct[0] != "0" else "1") + ct[1:]
        self.path.write_text(json.dumps(data))
        with self.assertRaises(WalletError):
            Wallet.load(self.path, "password123")


if __name__ == "__main__":
    unittest.main()
