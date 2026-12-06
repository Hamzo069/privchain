"""1.13 P-INPUT: token create, certificate list/export, uppercase addresses, duplicate notarization."""
import json
import unittest
from unittest import mock

from privchain import certs, crypto, notary, report, tokens
from privchain import tx as txm
from privchain.chain import ValidationError
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF, ChainFixture


class InputFixture(ChainFixture):
    def setUp(self):
        super().setUp()
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.wallet = Wallet.create(self.dir / "w", "password1")

    def tearDown(self):
        self._kdf.stop()
        super().tearDown()


class TokenCreateTest(InputFixture, unittest.TestCase):
    def test_rejected_input_creates_no_keys(self):
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 10)
        before = len(Wallet.load(self.dir / "w", "password1").keys())
        for symbol, name, supply in (("x", "Name", 10), ("GUT", "   ", 10), ("GUT", "Name", 0), ("PUNKT", "Neu", 5)):
            with self.subTest(symbol=symbol, name=name, supply=supply), self.assertRaises(ValidationError):
                tokens.create_token(self.chain, self.wallet, symbol, name, supply)
        self.assertEqual(len(Wallet.load(self.dir / "w", "password1").keys()), before)

    def test_input_normalized_before_signing(self):
        t = tokens.create_token(self.chain, self.wallet, " punkt ", "  Punkte ", 10)
        self.assertEqual((t["payload"]["symbol"], t["payload"]["name"]), ("PUNKT", "Punkte"))


class AddressTest(InputFixture, unittest.TestCase):
    def test_normalize_address(self):
        a = "pc1" + "ab" * 20
        self.assertEqual(tokens.normalize_address(" PC1" + "AB" * 20 + "\n"), a)
        for v in ("pc1xyz", "PC1" + "AB" * 21, 5, None):
            self.assertEqual(tokens.normalize_address(v), v)

    def test_send_to_uppercase_address_signs_lowercase(self):
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Punkte", 10)
        self.chain.produce_block(self.authority)
        to = txm.address(crypto.SigningKey().public_hex)
        [tid] = tokens.send(self.chain, self.wallet, "PUNKT", to.upper(), 3)
        t = next(t for t in self.store.mempool() if t["id"] == tid)
        self.assertIn({"to": to, "amount": 3}, t["payload"]["outputs"])


class NotaryDuplicateTest(InputFixture, unittest.TestCase):
    def test_second_notarization_refused_unless_again(self):
        sha, salts = "ab" * 32, self.dir / "salts"
        t, _ = notary.notarize(self.chain, crypto.SigningKey(), sha, salts)
        mempool = len(self.store.mempool())
        with self.assertRaises(notary.AlreadyNotarized) as e:  # still pending: double click / second tab
            notary.notarize(self.chain, crypto.SigningKey(), sha, salts)
        self.assertIn(t["id"][:16], str(e.exception))
        self.assertIsInstance(e.exception, ValidationError)
        self.assertEqual(len(self.store.mempool()), mempool)
        self.chain.produce_block(self.authority)
        self.assertRaises(notary.AlreadyNotarized, notary.notarize, self.chain, crypto.SigningKey(), sha, salts)
        t2, _ = notary.notarize(self.chain, crypto.SigningKey(), sha, salts, again=True)  # ext API path (D5)
        self.assertNotEqual(t2["id"], t["id"])


class CertListExportTest(InputFixture, unittest.TestCase):
    def issue(self, title="Erste Hilfe"):
        return certs.issue(self.chain, self.wallet, self.dir / "certs", "Verein", title, "Max Muster")

    def test_same_day_list_ordered_by_tx(self):
        ids = [self.issue()["tx"] for _ in range(3)]
        listed = certs.issued_list(self.store, self.dir / "certs")
        self.assertEqual([c["tx"] for c in listed], sorted(ids, reverse=True))

    def test_export_issued_unique_and_safe(self):
        a, b = self.issue("../Kurs/1"), self.issue("../Kurs/1")
        out = self.dir / "export"
        pa, pb = certs.export_issued(a, out), certs.export_issued(b, out)
        self.assertEqual(len({*pa, *pb}), 4)
        for p in pa + pb:
            self.assertEqual(p.parent, out)
        self.assertEqual(json.loads(pa[0].read_text(encoding="utf-8")), a)
        self.assertTrue(pa[1].read_bytes().startswith(b"%PDF"))
        self.assertEqual(pa[0].name, f"Zertifikat ..Kurs1 {a['tx'][:8]}.json")
        self.assertEqual(certs.safe_name("/..", "Zertifikat"), "Zertifikat")

    def test_unrenderable_characters_rejected_before_tx(self):
        stub = lambda text: "".join(c for c in text if c in "łś")  # stands in for P-PDF's report.unsupported
        keys = len(self.wallet.keys())
        with mock.patch.object(report, "unsupported", stub, create=True):
            with self.assertRaises(ValidationError) as e:
                certs.issue(self.chain, self.wallet, self.dir / "certs", "Verein", "Kurs", "Łukasz Wiśniewski ś")
            self.assertIn("ś", str(e.exception))
            self.assertEqual(self.store.mempool(), [])
            self.assertEqual(len(self.wallet.keys()), keys)
            self.issue()  # cp1252 names stay fine
        self.assertEqual(len(self.store.mempool()), 1)

    def test_details_limit_for_ui(self):
        # P-UI hardcodes these maxlength values; the server limit is the single source of truth
        self.assertEqual({k: certs.FIELDS[k] for k in ("issuer_name", "title", "holder", "details")},
                         {"issuer_name": 80, "title": 120, "holder": 120, "details": 1000})


if __name__ == "__main__":
    unittest.main()
