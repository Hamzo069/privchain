import unittest
from unittest import mock

from privchain import crypto
from tests.helpers import FAST_KDF


def _box(**kdf):
    box = crypto.seal("pw", b"secret", b"aad", FAST_KDF)
    box["kdf"].update(kdf)
    return box


class ChainKdfTest(unittest.TestCase):
    def test_1gib_box_refused_without_argon2(self):
        box = _box(m=1 << 20)  # 1 GiB, still inside _KDF_LIMITS
        for strict in (False, True):
            with mock.patch.object(crypto, "Argon2id") as argon, self.assertRaises(crypto.CryptoError) as e:
                crypto.open_sealed("pw", box, b"aad", strict=strict)
            argon.assert_not_called()
            self.assertIn("Sicherheitsgründen", str(e.exception))

    def test_non_default_params_refused_strict(self):
        for kdf in (FAST_KDF, {"t": 10, "m": 65536, "p": 4}, {"t": 3, "m": 65536, "p": 1}):
            box = _box(**kdf)
            with mock.patch.object(crypto, "Argon2id") as argon, self.assertRaises(crypto.CryptoError) as e:
                crypto.open_sealed("pw", box, b"aad", strict=True)
            argon.assert_not_called()
            self.assertIn("Ungewöhnliche Verschlüsselungsparameter", str(e.exception))

    def test_default_box_opens_strict(self):
        box = crypto.seal("pw", b"secret", b"aad")
        self.assertEqual(crypto.open_sealed("pw", box, b"aad", strict=True), b"secret")

    def test_non_strict_keeps_own_small_params(self):
        self.assertEqual(crypto.open_sealed("pw", _box(), b"aad"), b"secret")


if __name__ == "__main__":
    unittest.main()
