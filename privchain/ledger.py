"""Chain state (token balances, certificates) derived by replaying the chain. Nothing here is stored –
the blocks are the truth.

Rules (checked for every block, so double spends or overdrafts can never become valid):
  token_create  {symbol, name, supply, to}   symbol must be new; the whole fixed supply goes to `to`.
                                             Nobody can ever create more of a token afterwards.
  transfer      {token, to, amount[, change]} the signer's address must hold `amount`.
                                             With `change`, the REST of the signer's balance moves to that
                                             (fresh) address, so the old address ends up empty and is never
                                             reused – the same privacy idea as Bitcoin's change outputs.
  cert_issue    {digest}                     an issuer commits to a certificate by its fingerprint only –
                                             no name or content on chain. Each fingerprint exists once.
  cert_revoke   {cert}                       revokes a cert_issue tx; only its original issuer (same key) may.
shortcut: the ledger is rebuilt from genesis on each use (O(chain)); add a cached state table when chains get large.
"""
import re
from collections import defaultdict

from . import tx as txm

SYMBOL = re.compile(r"^[A-Z][A-Z0-9]{1,7}$")
ADDRESS = re.compile(r"^pc1[0-9a-f]{40}$")
MAX_SUPPLY = 10 ** 15


class LedgerError(ValueError):
    pass


def _int(v, lo, hi, what):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise txm.TxError(f"{what} must be a whole number between {lo} and {hi}")


def _addr(v, what):
    if not isinstance(v, str) or not ADDRESS.match(v):
        raise txm.TxError(f"{what} is not a valid address (pc1…)")


@txm.register_type("token_create")
def _validate_create(p):
    if not isinstance(p, dict) or set(p) != {"symbol", "name", "supply", "to"}:
        raise txm.TxError("token_create payload must be {symbol, name, supply, to}")
    if not isinstance(p["symbol"], str) or not SYMBOL.match(p["symbol"]):
        raise txm.TxError("symbol: 2–8 characters, A–Z and 0–9, starting with a letter")
    if not isinstance(p["name"], str) or not 1 <= len(p["name"].strip()) <= 40:
        raise txm.TxError("name: 1–40 characters")
    _int(p["supply"], 1, MAX_SUPPLY, "supply")
    _addr(p["to"], "to")


@txm.register_type("transfer")
def _validate_transfer(p):
    if not isinstance(p, dict) or set(p) not in ({"token", "to", "amount"}, {"token", "to", "amount", "change"}):
        raise txm.TxError("transfer payload must be {token, to, amount[, change]}")
    if not isinstance(p["token"], str) or not SYMBOL.match(p["token"]):
        raise txm.TxError("invalid token symbol")
    _addr(p["to"], "to")
    _int(p["amount"], 1, MAX_SUPPLY, "amount")
    if "change" in p:
        _addr(p["change"], "change")


def _hex64(v, what):
    if not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
        raise txm.TxError(f"{what} must be 64 lowercase hex characters")


@txm.register_type("cert_issue")
def _validate_cert_issue(p):
    if not isinstance(p, dict) or set(p) != {"digest"}:
        raise txm.TxError('cert_issue payload must be {"digest": …}')
    _hex64(p["digest"], "digest")


@txm.register_type("cert_revoke")
def _validate_cert_revoke(p):
    if not isinstance(p, dict) or set(p) != {"cert"}:
        raise txm.TxError('cert_revoke payload must be {"cert": <issue tx id>}')
    _hex64(p["cert"], "cert")


class Ledger:
    def __init__(self):
        self.balances = defaultdict(int)   # (symbol, address) -> amount
        self.tokens = {}                   # symbol -> {name, supply, created_tx}
        self.certs = {}                    # digest -> {tx, issuer, revoked_by}
        self.cert_ids = {}                 # issue tx id -> digest

    def copy(self) -> "Ledger":
        c = Ledger()
        c.balances.update(self.balances)
        c.tokens, c.certs, c.cert_ids = dict(self.tokens), dict(self.certs), dict(self.cert_ids)
        return c

    def apply(self, t: dict) -> None:
        """Apply one (already signature-checked) transaction. Raises LedgerError if it breaks a rule."""
        p = t["payload"]
        if t["type"] == "token_create":
            if p["symbol"] in self.tokens:
                raise LedgerError(f"Token {p['symbol']} existiert bereits.")
            self.tokens[p["symbol"]] = {"name": p["name"].strip(), "supply": p["supply"], "created_tx": t["id"]}
            self.balances[(p["symbol"], p["to"])] += p["supply"]
        elif t["type"] == "transfer":
            sym, sender = p["token"], txm.address(t["sender"])
            if sym not in self.tokens:
                raise LedgerError(f"Unbekannter Token {sym}")
            have = self.balances[(sym, sender)]
            if p["amount"] > have:
                raise LedgerError(f"Guthaben reicht nicht: {sender} hat {have} {sym}, will {p['amount']} senden.")
            if p.get("change") == sender:
                raise LedgerError("Wechselgeld muss an eine andere Adresse gehen.")
            self.balances[(sym, sender)] -= p["amount"]
            self.balances[(sym, p["to"])] += p["amount"]
            if "change" in p:
                rest = self.balances.pop((sym, sender))
                self.balances[(sym, p["change"])] += rest
        elif t["type"] == "cert_issue":
            if p["digest"] in self.certs:
                raise LedgerError("Dieses Zertifikat wurde bereits ausgestellt.")
            self.certs[p["digest"]] = {"tx": t["id"], "issuer": txm.address(t["sender"]), "revoked_by": None}
            self.cert_ids[t["id"]] = p["digest"]
        elif t["type"] == "cert_revoke":
            digest = self.cert_ids.get(p["cert"])
            if digest is None:
                raise LedgerError("Unbekanntes Zertifikat.")
            cert = self.certs[digest]
            if cert["issuer"] != txm.address(t["sender"]):
                raise LedgerError("Nur der Aussteller kann ein Zertifikat widerrufen.")
            if cert["revoked_by"]:
                raise LedgerError("Zertifikat ist bereits widerrufen.")
            self.certs[digest] = {**cert, "revoked_by": t["id"]}  # new dict: copies stay independent

    def balance(self, symbol: str, address: str) -> int:
        return self.balances.get((symbol, address), 0)

    @classmethod
    def from_store(cls, store, include_mempool: bool = False) -> "Ledger":
        led = cls()
        for _, _, b in store.iter_blocks():
            for t in b["txs"]:
                led.apply(t)
        if include_mempool:
            for t in store.mempool():
                try:
                    led.apply(t)
                except LedgerError:
                    pass  # conflicting pending tx – produce_block will drop it
        return led
