"""Chain state (token balances, certificates) derived by replaying the chain. Nothing here is stored –
the blocks are the truth.

Rules (checked for every block, so double spends or overdrafts can never become valid):
  token_create  {symbol, name, supply, to}   symbol must be new; the whole fixed supply goes to `to`.
                                             Nobody can ever create more of a token afterwards.
  transfer      {token, to, amount[, change]} the signer's address must hold `amount`.
                                             With `change`, the REST of the signer's balance moves to that
                                             (fresh) address, so the old address ends up empty and is never
                                             reused – the same privacy idea as Bitcoin's change outputs.
  transfer v2   {token, inputs, outputs}     inputs [{from, amount}] (each signed by its key) need
                                             0 < amount <= balance; outputs [{to, amount}] add up to the
                                             inputs. Declared amounts: a payment arriving at an input
                                             meanwhile cannot invalidate the transfer. The wallet spends
                                             inputs in full; the rest is an ordinary output (no "change").
  cert_issue    {digest}                     an issuer commits to a certificate by its fingerprint only –
                                             no name or content on chain. v1: each fingerprint exists once.
                                             v2: unique per (fingerprint, issuer address) – the v2 fingerprint
                                             includes the issuer key, so a copied one cannot block the issuer.
  cert_revoke   {cert}                       revokes a cert_issue tx; only its original issuer (same key) may.
The confirmed state is cached per DB and tip (chain.cached_state); only new blocks are replayed.
shortcut: the cache keeps every tx id in RAM (~100 B each, ~100 MB at 1M txs); switch to a SQLite lookup then.
"""
import re
from collections import defaultdict

from . import tx as txm

SYMBOL = re.compile(r"^[A-Z][A-Z0-9]{1,7}$")
ADDRESS = re.compile(r"^pc1[0-9a-f]{40}$")
MAX_SUPPLY = 10 ** 15
MAX_IO = 8  # inputs / outputs per v2 transfer


class LedgerError(ValueError):
    pass


def _int(v, lo, hi, what):
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise txm.TxError(f"{what} must be a whole number between {lo} and {hi}")


def _addr(v, what):
    if not isinstance(v, str) or not ADDRESS.match(v):
        raise txm.TxError(f"{what} is not a valid address (pc1…)")


@txm.register_type("token_create")
def _validate_create(p, version=1):
    if not isinstance(p, dict) or set(p) != {"symbol", "name", "supply", "to"}:
        raise txm.TxError("token_create payload must be {symbol, name, supply, to}")
    if not isinstance(p["symbol"], str) or not SYMBOL.match(p["symbol"]):
        raise txm.TxError("symbol: 2–8 characters, A–Z and 0–9, starting with a letter")
    if not isinstance(p["name"], str) or not 1 <= len(p["name"].strip()) <= 40:
        raise txm.TxError("name: 1–40 characters")
    _int(p["supply"], 1, MAX_SUPPLY, "supply")
    _addr(p["to"], "to")


@txm.register_type("transfer")
def _validate_transfer(p, version=1):
    if version >= 2:
        if not isinstance(p, dict) or set(p) != {"token", "inputs", "outputs"}:
            raise txm.TxError("transfer payload must be {token, inputs, outputs}")
        if not isinstance(p["token"], str) or not SYMBOL.match(p["token"]):
            raise txm.TxError("invalid token symbol")
        ins, outs = p["inputs"], p["outputs"]
        if not isinstance(ins, list) or not 1 <= len(ins) <= MAX_IO or not isinstance(outs, list) \
                or not 1 <= len(outs) <= MAX_IO:
            raise txm.TxError(f"transfer needs 1 to {MAX_IO} inputs and outputs")
        for i in ins:
            if not isinstance(i, dict) or set(i) != {"from", "amount"}:
                raise txm.TxError("input must be {from, amount}")
            _addr(i["from"], "from")
            _int(i["amount"], 1, MAX_SUPPLY, "amount")
        for o in outs:
            if not isinstance(o, dict) or set(o) != {"to", "amount"}:
                raise txm.TxError("output must be {to, amount}")
            _addr(o["to"], "to")
            _int(o["amount"], 1, MAX_SUPPLY, "amount")
        froms, tos = [i["from"] for i in ins], [o["to"] for o in outs]
        if len(set(froms)) != len(froms) or len(set(tos)) != len(tos) or set(froms) & set(tos):
            raise txm.TxError("inputs and outputs must be distinct and must not overlap")
        if sum(i["amount"] for i in ins) != sum(o["amount"] for o in outs):
            raise txm.TxError("inputs and outputs must add up to the same amount")
        return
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
def _validate_cert_issue(p, version=1):
    if not isinstance(p, dict) or set(p) != {"digest"}:
        raise txm.TxError('cert_issue payload must be {"digest": …}')
    _hex64(p["digest"], "digest")


@txm.register_type("cert_revoke")
def _validate_cert_revoke(p, version=1):
    if not isinstance(p, dict) or set(p) != {"cert"}:
        raise txm.TxError('cert_revoke payload must be {"cert": <issue tx id>}')
    _hex64(p["cert"], "cert")


def cert_key(digest: str, issuer_address: str | None = None):
    """Ledger key of a certificate: v1 the bare digest (globally unique), v2 (digest, issuer address)."""
    return digest if issuer_address is None else (digest, issuer_address)


class Ledger:
    def __init__(self):
        self.balances = defaultdict(int)   # (symbol, address) -> amount
        self.tokens = {}                   # symbol -> {name, supply, created_tx}
        self.certs = {}                    # cert_key(...) -> {tx, issuer, revoked_by}
        self.cert_ids = {}                 # issue tx id -> cert key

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
        elif t["type"] == "transfer" and t["version"] == 2:
            sym = p["token"]
            if sym not in self.tokens:
                raise LedgerError(f"Unbekannter Token {sym}")
            for i in p["inputs"]:
                have = self.balance(sym, i["from"])
                if i["amount"] > have:
                    raise LedgerError(f"Guthaben reicht nicht: {i['from']} hat {have} {sym}, will {i['amount']} senden.")
            for i in p["inputs"]:
                self.balances[(sym, i["from"])] -= i["amount"]
            for o in p["outputs"]:
                self.balances[(sym, o["to"])] += o["amount"]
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
            issuer = txm.address(t["sender"])
            key = cert_key(p["digest"], issuer if t["version"] == 2 else None)
            if key in self.certs:
                raise LedgerError("Dieses Zertifikat wurde bereits ausgestellt.")
            self.certs[key] = {"tx": t["id"], "issuer": issuer, "revoked_by": None}
            self.cert_ids[t["id"]] = key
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
        from .chain import cached_state  # lazy: chain imports ledger
        st = cached_state(store)
        led = st.ledger.copy() if st else cls()
        if include_mempool:
            for t in store.mempool():
                try:
                    led.apply(t)
                except LedgerError:
                    pass  # conflicting pending tx – produce_block will drop it
        return led
