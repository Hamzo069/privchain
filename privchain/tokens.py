"""Wallet-side token operations, shared by the desktop app and the CLI."""
from . import tx as txm
from .chain import Blockchain, ValidationError
from .ledger import Ledger
from .wallet import Wallet


def create_token(chain: Blockchain, wallet: Wallet, symbol: str, name: str, supply: int) -> dict:
    issuer, holder = wallet.new_key("token-issuer"), wallet.new_key("receive")
    t = txm.create(issuer, "token_create", {"symbol": symbol, "name": name, "supply": supply,
                                            "to": txm.address(holder.public_hex)})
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
    """Pay `amount` from own addresses, largest balances first (one transfer per source address).
    Each source address is emptied: the rest goes to a fresh change address of this wallet."""
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 1:
        raise ValidationError("amount must be a positive whole number")
    ledger = Ledger.from_store(chain.store, include_mempool=True)
    sources = sorted(((ledger.balance(symbol, k["address"]), k["address"]) for k in wallet.keys()), reverse=True)
    sources = [(bal, addr) for bal, addr in sources if bal > 0]
    if sum(bal for bal, _ in sources) < amount:
        raise ValidationError(f"not enough {symbol}: you have {sum(b for b, _ in sources)}")
    ids, remaining = [], amount
    for bal, addr in sources:
        part = min(bal, remaining)
        payload = {"token": symbol, "to": to, "amount": part}
        if bal > part:
            payload["change"] = receive_address(wallet)
        t = txm.create(wallet.key_for(addr), "transfer", payload)
        chain.submit(t)
        ids.append(t["id"])
        remaining -= part
        if not remaining:
            break
    return ids


def token_list(store) -> list[dict]:
    led = Ledger.from_store(store)
    return [{"symbol": s, **i, "holders": sum(1 for (sym, _), v in led.balances.items() if sym == s and v > 0)}
            for s, i in sorted(led.tokens.items())]


def address_balances(store, address: str) -> list[dict]:
    led = Ledger.from_store(store)
    return [{"symbol": s, "balance": led.balance(s, address)} for s in sorted(led.tokens) if led.balance(s, address)]
