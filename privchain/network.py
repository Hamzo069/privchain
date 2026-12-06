"""Network manager for the desktop app: P2P server, optional Tor, periodic sync with configured peers.

Pending transactions go out through relay.Relay (one by one, random delay, own Tor circuit each). Only the creator
(node key present) or a participant who opted in (node.json `publish_onion: true`) publishes an onion service.
"""
import threading
import time

from . import p2p
from .relay import Relay
from .node import DataDir
from .tor import Tor, free_port

SYNC_INTERVAL = 60
MAX_PEERS = 20


class Network:
    def __init__(self, dd: DataDir, lock, use_tor: bool = True):
        self.dd, self.lock, self.use_tor = dd, lock, use_tor
        self.server = self.tor = None
        self.state, self.error, self.onion, self.socks_port = "off", None, None, None
        self.peer_status: dict[str, dict] = {}
        self._stop = threading.Event()
        self._ready = threading.Event()
        self.relay = Relay(dd, lock, self)

    # -- lifecycle ---------------------------------------------------------------------------
    def start(self) -> None:
        if self.server:
            return
        port = self.dd.config().get("p2p_port") or free_port()  # stable, so a local test peer keeps its address
        self.dd.update_config(p2p_port=port)
        self.server = p2p.make_p2p_server(self.dd, self.lock, port, own_onion=lambda: self.onion)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self._stop.clear()
        self._ready.clear()
        threading.Thread(target=self._run, daemon=True).start()
        threading.Thread(target=self.relay.run, args=(self._stop,), daemon=True).start()

    def _run(self) -> None:
        if self.use_tor:
            self.state, self.error = "starting", None
            try:  # any failure (Tor missing, PermissionError, stop() racing us) must end in "error", never hang
                tor = self.tor = Tor(self.dd.root / "tor", self.server.server_address[1], publish=self.publish_onion)
                self.onion, self.socks_port = tor.start()
                if self._stop.is_set():  # stopped while Tor was starting
                    tor.stop()
                    return
            except Exception as e:
                if not self._stop.is_set():  # after stop() the state stays "off"
                    self.state, self.error = "error", str(e) or type(e).__name__
                self._ready.set()
                return
        self.state = "ready"
        self._ready.set()
        while not self._stop.is_set():
            if self.dd.initialized:
                self.sync_all()
            self._stop.wait(SYNC_INTERVAL)

    def stop(self) -> None:
        self._stop.set()
        if self.tor:
            self.tor.stop()
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        self.server = self.tor = self.onion = self.socks_port = None
        self.state = "off"
        self._ready.set()  # wake wait_ready(); it reports "off"
        self.relay.wake.set()  # let the relay thread see the stop

    @property
    def publish_onion(self) -> bool:
        return self.dd.node_key.exists() or self.dd.config().get("publish_onion") is True

    def ots_socks_port(self) -> int | None:
        """SOCKS port for OpenTimestamps requests; None = direct (network off, or loopback test mode without Tor).
        With the network on, OTS never silently falls back to a direct connection."""
        if not self.dd.config().get("network_enabled"):
            return None
        if self.state != "ready":
            raise p2p.PeerError("Netzwerk ist eingeschaltet, aber Tor ist nicht bereit – Nachweise werden nicht "
                                "direkt abgefragt. Warte, bis Tor verbunden ist, oder schalte das Netzwerk aus.")
        return self.socks_port

    def wait_ready(self, timeout: float = 200) -> None:
        if not self._ready.wait(timeout) or self.state != "ready":
            raise p2p.PeerError(f"network not ready: {self.error or self.state}")

    # -- peers -------------------------------------------------------------------------------
    def peer(self, addr: str) -> p2p.Peer:
        return p2p.Peer(addr, self.socks_port)

    def sync_all(self) -> dict:
        for addr in self.dd.config().get("peers", []):
            try:
                result = p2p.sync(self.dd, self.lock, self.peer(addr))
                self.peer_status[addr] = {"ok": True, "time": int(time.time()), **result}
            except p2p.ForkConflict as e:
                self.peer_status[addr] = {"ok": False, "time": int(time.time()), "conflict": True, "error": str(e)}
            except Exception as e:  # one bad peer must never stop syncing the others (or kill the sync thread)
                self.peer_status[addr] = {"ok": False, "time": int(time.time()), "error": str(e)[:300] or type(e).__name__}
        self.relay.wake.set()  # pull only; the relay sends pending txs in the background
        return self.peer_status

    def _peer_status(self, addr: str) -> dict:
        r = self.relay.state.get(addr, {})
        return {"address": addr, "conflict": False, **r, **self.peer_status.get(addr, {}), "sent": r.get("sent", 0),
                "outdated": r.get("outdated", False)}

    def status(self) -> dict:
        port = self.server.server_address[1] if self.server else None
        return {"enabled": bool(self.dd.config().get("network_enabled")), "state": self.state, "error": self.error,
                "onion": self.onion, "local_address": f"127.0.0.1:{port}" if port else None, "tor": self.use_tor,
                "publish_onion": self.publish_onion,
                "peers": [self._peer_status(a) for a in self.dd.config().get("peers", [])]}
