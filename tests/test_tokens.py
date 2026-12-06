import unittest
from unittest import mock

from privchain import block as blk
from privchain import crypto, tokens
from privchain import tx as txm
from privchain.chain import ValidationError, _seal, consensus_from_genesis
from privchain.ledger import Ledger, LedgerError
from privchain.wallet import Wallet
from tests.helpers import FAST_KDF, ChainFixture


def addr(k):
    return txm.address(k.public_hex)


class LedgerRulesTest(unittest.TestCase):
    def setUp(self):
        self.issuer, self.alice, self.bob = crypto.SigningKey(), crypto.SigningKey(), crypto.SigningKey()
        self.led = Ledger()
        self.led.apply(txm.create(self.issuer, "token_create",
                                  {"symbol": "PUNKT", "name": "Punkte", "supply": 100, "to": addr(self.alice)}))

    def transfer(self, key, to, amount, change=None):
        p = {"token": "PUNKT", "to": addr(to), "amount": amount}
        if change:
            p["change"] = addr(change)
        return txm.create(key, "transfer", p)

    def test_create_and_transfer(self):
        self.assertEqual(self.led.balance("PUNKT", addr(self.alice)), 100)
        self.led.apply(self.transfer(self.alice, self.bob, 30))
        self.assertEqual((self.led.balance("PUNKT", addr(self.alice)), self.led.balance("PUNKT", addr(self.bob))), (70, 30))

    def test_change_empties_old_address(self):
        fresh = crypto.SigningKey()
        self.led.apply(self.transfer(self.alice, self.bob, 30, change=fresh))
        self.assertEqual(self.led.balance("PUNKT", addr(self.alice)), 0)
        self.assertEqual(self.led.balance("PUNKT", addr(fresh)), 70)
        self.assertEqual(sum(self.led.balances.values()), 100)  # nothing created or lost

    def test_rule_violations(self):
        cases = {
            "overdraft": self.transfer(self.alice, self.bob, 101),
            "spend someone else's": self.transfer(self.bob, self.alice, 1),
            "change to self": self.transfer(self.alice, self.bob, 1, change=self.alice),
            "duplicate symbol": txm.create(self.bob, "token_create",
                                           {"symbol": "PUNKT", "name": "Fake", "supply": 10**9, "to": addr(self.bob)}),
            "unknown token": txm.create(self.alice, "transfer", {"token": "GELD", "to": addr(self.bob), "amount": 1}),
        }
        for name, t in cases.items():
            with self.subTest(name), self.assertRaises(LedgerError):
                self.led.copy().apply(t)

    def test_payload_validation(self):
        k = crypto.SigningKey()
        bad = [("token_create", {"symbol": "punkt", "name": "x", "supply": 1, "to": addr(k)}),
               ("token_create", {"symbol": "PUNKT", "name": "x", "supply": 0, "to": addr(k)}),
               ("token_create", {"symbol": "PUNKT", "name": "x", "supply": 10, "to": "pc1nope"}),
               ("transfer", {"token": "PUNKT", "to": addr(k), "amount": -5}),
               ("transfer", {"token": "PUNKT", "to": addr(k), "amount": True}),
               ("transfer", {"token": "PUNKT", "to": addr(k), "amount": 1, "memo": "Max Mustermann"})]
        for tp, p in bad:
            with self.subTest(p), self.assertRaises(txm.TxError):
                txm.create(k, tp, p)


class ChainTokenTest(ChainFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        self._kdf.start()
        self.wallet = Wallet.create(self.dir / "w", "password1")
        tokens.create_token(self.chain, self.wallet, "PUNKT", "Vereinspunkte", 1000)
        self.chain.produce_block(self.authority)

    def tearDown(self):
        self._kdf.stop()
        super().tearDown()

    def mine(self):
        return {r["symbol"]: r for r in tokens.balances(self.store, self.wallet)}

    def test_send_with_change_and_coin_selection(self):
        other = Wallet.create(self.dir / "o", "password1")
        to = tokens.receive_address(other)
        self.assertEqual(len(tokens.send(self.chain, self.wallet, "PUNKT", to, 300)), 1)
        self.assertEqual(self.mine()["PUNKT"]["pending"], 700)
        self.assertEqual(self.mine()["PUNKT"]["confirmed"], 1000)
        self.chain.produce_block(self.authority)
        self.assertEqual(tokens.balances(self.store, other)[0]["confirmed"], 300)
        # two of the other wallet's addresses together pay 350 -> one v2 transfer with two inputs
        tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(other), 100)
        self.chain.produce_block(self.authority)
        ids = tokens.send(self.chain, other, "PUNKT", tokens.receive_address(self.wallet), 350)
        self.assertEqual(len(ids), 1)
        self.assertEqual(len(self.store.get_tx(ids[0])[0]["payload"]["inputs"]), 2)
        self.chain.produce_block(self.authority)
        self.assertEqual(self.mine()["PUNKT"]["confirmed"], 950)
        self.assertEqual(tokens.balances(self.store, other)[0]["confirmed"], 50)
        self.assertTrue(self.chain.validate_chain()["ok"])
        with self.assertRaisesRegex(ValidationError, "Nicht genug"):
            tokens.send(self.chain, other, "PUNKT", to, 51)

    def test_history_nets_change_and_self_transfers(self):
        other = Wallet.create(self.dir / "o", "password1")
        hist = lambda w: [(h["symbol"], h["amount"], h["direction"], h["pending"]) for h in tokens.history(self.store, w)]
        self.assertEqual(hist(self.wallet), [("PUNKT", 1000, "in", False)])  # token_create = initial supply in
        tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(self.wallet), 400)  # to self: nets 0
        out_id = tokens.send(self.chain, self.wallet, "PUNKT", tokens.receive_address(other), 300)[0]  # with change
        self.assertEqual(hist(self.wallet), [("PUNKT", 300, "out", True), ("PUNKT", 1000, "in", False)])
        self.chain.produce_block(self.authority)
        tokens.send(self.chain, other, "PUNKT", tokens.receive_address(self.wallet), 50)
        h = tokens.history(self.store, self.wallet)
        self.assertEqual(hist(self.wallet), [("PUNKT", 50, "in", True), ("PUNKT", 300, "out", False),
                                             ("PUNKT", 1000, "in", False)])
        self.assertEqual((h[1]["id"], set(h[1])), (out_id, {"id", "time", "symbol", "amount", "direction", "pending"}))
        self.assertEqual(hist(other), [("PUNKT", 50, "out", True), ("PUNKT", 300, "in", False)])

    def test_double_spend_in_mempool_rejected(self):
        holder = next(k for k in self.wallet.keys() if k["label"] == "receive")
        key = self.wallet.key_for(holder["address"])
        target = txm.address(crypto.SigningKey().public_hex)
        self.chain.submit(txm.create(key, "transfer", {"token": "PUNKT", "to": target, "amount": 800}))
        with self.assertRaisesRegex(ValidationError, "Guthaben reicht nicht"):
            self.chain.submit(txm.create(key, "transfer", {"token": "PUNKT", "to": target, "amount": 800}))

    def test_signed_overdraft_block_detected(self):
        """Even the authority cannot put an uncovered transfer into a valid chain."""
        poor = crypto.SigningKey()
        t = txm.create(poor, "transfer", {"token": "PUNKT", "to": addr(crypto.SigningKey()), "amount": 5})
        prev = self.store.get_block(self.store.height())
        header = {"version": blk.BLOCK_VERSION, "height": prev["header"]["height"] + 1,
                  "timestamp": prev["header"]["timestamp"], "prev_hash": prev["hash"],
                  "merkle_root": blk.merkle_root([t["id"]]), "tx_count": 1, "consensus": None, "extra": {}}
        self.store.append_block(_seal(header, [t], consensus_from_genesis(self.chain.genesis, self.authority)))
        rep = self.chain.validate_chain()
        self.assertFalse(rep["ok"])
        self.assertIn("Guthaben reicht nicht", rep["errors"][0])

    def test_token_list_and_address(self):
        holder = next(k for k in self.wallet.keys() if k["label"] == "receive")["address"]
        self.assertEqual(tokens.token_list(self.store)[0]["holders"], 1)
        self.assertEqual(tokens.address_balances(self.store, holder), [{"symbol": "PUNKT", "balance": 1000}])


if __name__ == "__main__":
    unittest.main()
