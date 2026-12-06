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
        self._life = threading.Lock()  # start()/stop() bodies
        self._mu = threading.Lock()  # run identity check + state writes (see _current)
        self._thread = None
        self.relay = Relay(dd, lock, self)

    # -- lifecycle ---------------------------------------------------------------------------
    def start(self) -> None:
        with self._life:  # fast off/on from several request threads must never start two sync loops
            if self.server:
                return
            port = self.dd.config().get("p2p_port") or free_port()  # stable, so a local test peer keeps its address
            self.dd.update_config(p2p_port=port)
            self.server = p2p.make_p2p_server(self.dd, self.lock, port, own_onion=lambda: self.onion)
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
            stop = self._stop = threading.Event()  # own event per run: an old loop never sees the new run's "on"
            self._ready.clear()
            self._thread = threading.Thread(target=self._run, args=(stop,), daemon=True)
            self._thread.start()
            threading.Thread(target=self.relay.run, args=(stop,), daemon=True).start()

    def _current(self, stop: threading.Event, **values) -> bool:
        """Set attributes only while `stop` is the live run; False = this run was stopped/replaced."""
        with self._mu:
            if stop is not self._stop or stop.is_set():
                return False
            for k, v in values.items():
                setattr(self, k, v)
            return True

    def _run(self, stop: threading.Event | None = None) -> None:
        stop = stop or self._stop
        if self.use_tor:
            self._current(stop, state="starting", error=None)
            try:  # any failure (Tor missing, PermissionError, stop() racing us) must end in "error", never hang
                tor = Tor(self.dd.root / "tor", self.server.server_address[1], publish=self.publish_onion)
                if not self._current(stop, tor=tor):  # stopped before Tor was even created
                    return
                onion, socks_port = tor.start()
                if not self._current(stop, onion=onion, socks_port=socks_port):  # stopped while Tor was starting
                    tor.stop()
                    return
            except Exception as e:
                if self._current(stop, state="error", error=str(e) or type(e).__name__):  # after stop(): stays "off"
                    self._ready.set()
                return
        if not self._current(stop, state="ready"):
            return
        self._ready.set()
        while not stop.is_set():
            if self.dd.initialized:
                self.sync_all()
            stop.wait(SYNC_INTERVAL)

    def stop(self) -> None:
        with self._life:
            with self._mu:
                self._stop.set()
                tor, server, thread = self.tor, self.server, self._thread
                self.server = self.tor = self.onion = self.socks_port = self._thread = None
                self.state = "off"
            if tor:
                tor.stop()
            if server:
                server.shutdown()
                server.server_close()
            self._ready.set()  # wake wait_ready(); it reports "off"
            self.relay.wake.set()  # let the relay thread see the stop
            if thread and thread is not threading.current_thread():
                thread.join(5)  # Tor of the old run is down before a new start() can launch another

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
