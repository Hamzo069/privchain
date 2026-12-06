"""Relays this node's pending transactions to its peers, one at a time.

Privacy: every single send waits a random RELAY_DELAY first and uses fresh SOCKS credentials, so Tor puts it on
its own circuit. A peer (or the creator) therefore cannot tell from timing or from the connection which
transactions come from the same node. A v2 transaction is never sent to a protocol-1 peer (it would reject it).

Finish rules per (peer, tx): done once the peer accepted it or knows it, or rejected the tx itself for good
(see final_rejection). A rejection that depends on the peer's state (409, or a 400 from its ledger, e.g. a peer
still behind that does not know the token yet), network errors, 429 and 5xx are retried in the next round.
The state is kept in memory only and starts fresh after a restart.
"""
import secrets
import threading

from . import p2p
from .storage import SQLiteStorage

RELAY_DELAY = (5, 60)  # seconds, uniform, before each single send
INTERVAL = 60
OUTDATED = "Teilnehmer muss aktualisieren (PrivChain 1.12)."


# Discriminator: the /p2p/tx 400 message class. Blockchain.submit words these the same since 1.8, so they also
# work against older peers; anything else in a 400 (ledger rules) depends on the peer's chain state.
FINAL_400 = ("Ungültige Transaktion", "anderen Blockchain", "abgelaufen", "bereits bekannt", "Ungültiges JSON")


def final_rejection(e: p2p.PeerError) -> bool:
    """True if the peer will never take this tx: format/signature/chain mismatch, expiry, or a non-state 4xx."""
    if e.status is None or not 400 <= e.status < 500 or e.status in (409, 429):
        return False
    return e.status != 400 or any(m in str(e) for m in FINAL_400)


def relay_delay() -> float:
    lo, hi = RELAY_DELAY
    return lo + secrets.randbelow((hi - lo) * 1000 + 1) / 1000


class Relay:
    def __init__(self, dd, lock, network):
        self.dd, self.lock, self.network = dd, lock, network
        self.done: dict[str, set[str]] = {}  # peer -> tx ids finished for that peer
        self.state: dict[str, dict] = {}  # peer -> {"sent", "outdated"[, "error"]}, merged into Network.status()
        self.wake = threading.Event()
        self._busy = threading.Lock()  # the background round and the sync button never send twice in parallel

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.wake.wait(INTERVAL)
            self.wake.clear()
            if not stop.is_set() and self.dd.initialized and self.network.state == "ready":
                try:
                    self.relay_once(stop=stop)
                except Exception:  # never kill the relay thread; the next round retries
                    pass

    def relay_once(self, delay: float | None = None, stop: threading.Event | None = None) -> int:
        """One round over all peers and pending txs. `delay` overrides RELAY_DELAY (tests). -> number sent."""
        stop = stop or threading.Event()
        with self._busy:
            with self.lock:
                s = SQLiteStorage(self.dd.db)
                pending = s.mempool()
                s.close()
            ids = {t["id"] for t in pending}
            sent = 0
            for addr in self.dd.config().get("peers", []):
                done = self.done.setdefault(addr, set())
                done &= ids  # forget txs that left the mempool (mined or expired)
                st = self.state.setdefault(addr, {"sent": 0, "outdated": False})
                peer, protocol = self.network.peer(addr), None
                for t in pending:
                    if t["id"] in done:
                        continue
                    if stop.wait(relay_delay() if delay is None else delay):
                        return sent
                    try:
                        if t.get("version", 1) >= 2:
                            protocol = protocol or peer.info()["protocol"]
                            st["outdated"] = protocol < 2
                            if st["outdated"]:
                                st["error"] = OUTDATED
                                continue  # stays pending: sent once the peer has updated
                            st.pop("error", None)
                        peer.send_tx(t, isolation=secrets.token_hex(8))
                    except p2p.PeerError as e:
                        if final_rejection(e):
                            done.add(t["id"])  # rejected for good
                            continue
                        if e.status in (400, 409):
                            continue  # peer state (e.g. behind): retry this tx next round, try the others now
                        break  # offline, busy or rate limited: try this peer again next round
                    done.add(t["id"])
                    st["sent"] += 1
                    sent += 1
            return sent
