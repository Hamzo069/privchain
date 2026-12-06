"""Wallet-side token operations, shared by the desktop app and the CLI."""
import re
import secrets

from . import tx as txm
from .ledger import MAX_IO
from .chain import Blockchain, ValidationError
from .ledger import Ledger, LedgerError, _validate_create
from .wallet import Wallet


_ANY_CASE_ADDRESS = re.compile(r"pc1[0-9a-f]{40}", re.IGNORECASE)


def normalize_address(v):
    """User input only: 'PC1AB…' -> 'pc1ab…' (no case checksum, so lowercasing is lossless). Anything that is
    not an address comes back unchanged and fails validation with the usual message."""
    if isinstance(v, str) and _ANY_CASE_ADDRESS.fullmatch(v.strip()):
        return v.strip().lower()
    return v


def create_token(chain: Blockchain, wallet: Wallet, symbol: str, name: str, supply: int) -> dict:
    symbol, name = symbol.strip().upper(), name.strip()
    # validate before new_key: keys are persisted, a rejected input must not leave unused keys in the wallet
    try:
        _validate_create({"symbol": symbol, "name": name, "supply": supply, "to": "pc1" + "0" * 40})
    except txm.TxError as e:
        raise ValidationError(f"Ungültige Transaktion: {e}") from None
    if symbol in Ledger.from_store(chain.store, include_mempool=True).tokens:
        raise ValidationError(f"Token {symbol} existiert bereits.")
    issuer, holder = wallet.new_key("token-issuer"), wallet.new_key("receive")
    t = txm.create(issuer, "token_create", {"symbol": symbol, "name": name, "supply": supply,
                                            "to": txm.address(holder.public_hex)}, chain=chain.chain_id)
    chain.submit(t)
    return t


def receive_address(wallet: Wallet) -> str:
    """A fresh address for every payment – addresses are never handed out twice."""
    return txm.address(wallet.new_key("receive").public_hex)


def balances(store, wallet: Wallet) -> list[dict]:
    """Sum over all own addresses. `pending` includes transactions not yet in a block."""
    confirmed, pending = Ledger.from_store(store), Ledger.from_store(store, include_mempool=True)
    mine = [k["address"] for k in wallet.keys()]
    out = []
    for sym, info in sorted(pending.tokens.items()):
        c = sum(confirmed.balance(sym, a) for a in mine)
        p = sum(pending.balance(sym, a) for a in mine)
        if c or p:
            out.append({"symbol": sym, "name": info["name"], "supply": info["supply"], "confirmed": c, "pending": p})
    return out


def send(chain: Blockchain, wallet: Wallet, symbol: str, to: str, amount: int) -> list[str]:
    """Pay `amount` from own addresses, largest balances first, up to MAX_IO inputs per v2 transfer (more ->
    several txs). Inputs are spent completely; the rest is an ordinary output to a fresh own address.
    Inputs and outputs are shuffled and the signing sender is a random input, so the order reveals nothing."""
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 1:
        raise ValidationError("Menge muss eine positive ganze Zahl sein.")
    to = normalize_address(to)
    ledger = Ledger.from_store(chain.store, include_mempool=True)
    sources = sorted(((ledger.balance(symbol, k["address"]), k["address"]) for k in wallet.keys()), reverse=True)
    sources = [(bal, addr) for bal, addr in sources if bal > 0 and addr != to]  # an output may not be an input
    if sum(bal for bal, _ in sources) < amount:
        raise ValidationError(f"Nicht genug {symbol}: du hast {sum(b for b, _ in sources)}")
    ids, remaining, rnd = [], amount, secrets.SystemRandom()
    while remaining:
        group, total = [], 0
        while sources and len(group) < MAX_IO and total < remaining:
            bal, addr = sources.pop(0)
            group.append({"from": addr, "amount": bal})  # spent in full: no change label, nothing left behind
            total += bal
        part = min(total, remaining)
        outputs = [{"to": to, "amount": part}]
        if total > part:
            outputs.append({"to": receive_address(wallet), "amount": total - part})
        rnd.shuffle(group)
        rnd.shuffle(outputs)
        keys = [wallet.key_for(i["from"]) for i in group]
        t = txm.create(keys[0], "transfer", {"token": symbol, "inputs": group, "outputs": outputs},
                       chain=chain.chain_id, cosign=keys[1:])
        chain.submit(t)
        ids.append(t["id"])
        remaining -= part
    return ids


def token_list(store) -> list[dict]:
    led = Ledger.from_store(store)
    return [{"symbol": s, **i, "holders": sum(1 for (sym, _), v in led.balances.items() if sym == s and v > 0)}
            for s, i in sorted(led.tokens.items())]


def history(store, wallet: Wallet) -> list[dict]:
    """Token movements of this wallet, newest first: the net change of own balances per tx, so
    self-transfers and change net out. Replays the ledger, so it always matches `balances`."""
    mine = {k["address"] for k in wallet.keys()}
    led, out = Ledger(), []

    def apply(t, pending):
        p = t["payload"]
        if t["type"] not in ("token_create", "transfer"):
            return led.apply(t)
        sym = p["symbol"] if t["type"] == "token_create" else p["token"]
        touched = mine & ({p.get("to"), p.get("change"), txm.address(t["sender"])} | {i["from"] for i in p.get("inputs", ())}
                          | {o["to"] for o in p.get("outputs", ())})
        before = sum(led.balance(sym, a) for a in touched)
        led.apply(t)
        net = sum(led.balance(sym, a) for a in touched) - before
        if net:
            out.append({"id": t["id"], "time": t["timestamp"], "symbol": sym, "amount": abs(net),
                        "direction": "in" if net > 0 else "out", "pending": pending})

    for _, _, b in store.iter_blocks():
        for t in b["txs"]:
            apply(t, False)
    for t in store.mempool():
        try:
            apply(t, True)
        except LedgerError:
            pass  # conflicting pending tx, skipped like in Ledger.from_store
    return out[::-1]


def address_balances(store, address: str) -> list[dict]:
    led = Ledger.from_store(store)
    return [{"symbol": s, "balance": led.balance(s, address)} for s in sorted(led.tokens) if led.balance(s, address)]
