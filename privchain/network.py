"""Network manager for the desktop app: P2P server, optional Tor, periodic sync with configured peers."""
import threading
import time

from . import p2p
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

    def _run(self) -> None:
        if self.use_tor:
            self.state, self.error = "starting", None
            try:  # any failure (Tor missing, PermissionError, stop() racing us) must end in "error", never hang
                tor = self.tor = Tor(self.dd.root / "tor", self.server.server_address[1])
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
            except Exception as e:  # one bad peer must never stop syncing the others (or kill the sync thread)
                self.peer_status[addr] = {"ok": False, "time": int(time.time()), "error": str(e)[:300] or type(e).__name__}
        return self.peer_status

    def status(self) -> dict:
        port = self.server.server_address[1] if self.server else None
        return {"enabled": bool(self.dd.config().get("network_enabled")), "state": self.state, "error": self.error,
                "onion": self.onion, "local_address": f"127.0.0.1:{port}" if port else None, "tor": self.use_tor,
                "peers": [{"address": a, **self.peer_status.get(a, {})} for a in self.dd.config().get("peers", [])]}
