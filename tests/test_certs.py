import json
import unittest
from unittest import mock

from privchain import certs, crypto
from privchain import tx as txm
from privchain.chain import ValidationError
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF, ChainFixture


class CertTest(ChainFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.wallet = Wallet.create(self.dir / "w", "password1")
        self.store_dir = self.dir / "certs"
        self.doc = certs.issue(self.chain, self.wallet, self.store_dir, "Sportverein", "Erste Hilfe", "Max Muster", "16 UE")
        self.chain.produce_block(self.authority)

    def tearDown(self):
        self._kdf.stop()
        super().tearDown()

    def test_valid_and_private(self):
        r = certs.verify(self.store, self.doc)
        self.assertEqual((r["status"], r["issuer_matches_file"], r["block_height"]), ("valid", True, 1))
        raw = json.dumps([b for _, _, b in self.store.iter_blocks()])
        for secret in ("Max Muster", "Erste Hilfe", "Sportverein"):
            self.assertNotIn(secret, raw)                      # only the fingerprint is on chain
        self.assertTrue(certs.certificate_pdf(self.doc).startswith(b"%PDF"))

    def test_tampered_or_forged(self):
        changed = json.loads(json.dumps(self.doc))
        changed["content"]["holder"] = "Eva Muster"
        self.assertEqual(certs.verify(self.store, changed)["status"], "unknown")
        wrong_issuer = dict(self.doc, issuer_address=txm.address(crypto.SigningKey().public_hex))
        with self.assertRaisesRegex(ValidationError, "Aussteller-Schlüssel"):  # v2: key and address must match
            certs.verify(self.store, wrong_issuer)
        other = crypto.SigningKey().public_hex  # another key claimed consistently -> different fingerprint
        self.assertEqual(certs.verify(self.store, dict(self.doc, issuer_public_key=other,
                                                       issuer_address=txm.address(other)))["status"], "unknown")
        for junk in ({}, {"format": "privchain-certificate", "content": {"title": "x"}}, "text"):
            with self.assertRaises(ValidationError):
                certs.verify(self.store, junk)

    def test_same_content_different_fingerprint(self):
        again = certs.issue(self.chain, self.wallet, self.store_dir, "Sportverein", "Erste Hilfe", "Max Muster", "16 UE")
        self.assertNotEqual(certs.digest(again["content"]), certs.digest(self.doc["content"]))  # random salt
        self.assertEqual(again["issuer_address"], self.doc["issuer_address"])                 # stable issuer

    def test_revoke_rules(self):
        intruder = Wallet.create(self.dir / "x", "password1")
        with self.assertRaisesRegex(ValidationError, "Nur der Aussteller"):
            certs.revoke(self.chain, intruder, self.doc["tx"])
        with self.assertRaisesRegex(ValidationError, "Unbekanntes Zertifikat"):
            certs.revoke(self.chain, self.wallet, "ab" * 32)
        certs.revoke(self.chain, self.wallet, self.doc["tx"])
        with self.assertRaisesRegex(ValidationError, "bereits widerrufen"):
            certs.revoke(self.chain, self.wallet, self.doc["tx"])     # second one in mempool
        self.chain.produce_block(self.authority)
        r = certs.verify(self.store, self.doc)
        self.assertEqual(r["status"], "revoked")
        self.assertIn("revoked_at", r)
        self.assertEqual(certs.issued_list(self.store, self.store_dir)[0]["status"], "revoked")
        self.assertTrue(self.chain.validate_chain()["ok"])

    def test_duplicate_issue_rejected(self):
        d = certs.digest(self.doc["content"], self.doc["issuer_public_key"])
        t = txm.create(certs.issuer_key(self.wallet), "cert_issue", {"digest": d}, chain=self.chain.chain_id)
        with self.assertRaisesRegex(ValidationError, "bereits ausgestellt"):  # same issuer, same fingerprint
            self.chain.submit(t)
        v1 = {"digest": certs.digest(self.doc["content"])}  # v1 fingerprints stay globally unique
        self.chain.submit(txm.create(crypto.SigningKey(), "cert_issue", v1))
        with self.assertRaisesRegex(ValidationError, "bereits ausgestellt"):
            self.chain.submit(txm.create(crypto.SigningKey(), "cert_issue", v1))


if __name__ == "__main__":
    unittest.main()
