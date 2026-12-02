"""Peer-to-peer replication of one chain.

Roles: the chain's authority (from genesis) produces blocks; other nodes replicate them and relay their own
pending transactions to peers, so the authority can include them. Every received block goes through the same
full validation as local blocks - a malicious peer can withhold data but never inject invalid data.

Transport: peers are Tor onion services ("<56 chars>.onion"). Tor encrypts end to end and the onion address
authenticates the service, so no extra TLS is needed and nobody learns IP addresses. For testing on one PC,
"127.0.0.1:<port>" peers are allowed (loopback only).

Wire protocol (HTTP/1.1 + JSON):
  GET  /p2p/info              -> {"genesis", "height", "version"}
  GET  /p2p/blocks?from=N     -> {"blocks": [...]}  (at most MAX_BATCH)
  POST /p2p/tx                -> submit one transaction
"""
import http.client
import json
import re
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__
from .chain import Blockchain, ValidationError
from .node import DataDir
from .storage import SQLiteStorage

ONION_PORT = 7777
MAX_BATCH = 50
MAX_MEMPOOL = 5000
MAX_RESPONSE = 8 * 1024 * 1024
MAX_TX_BODY = 32 * 1024
TIMEOUT = 60  # Tor circuits can be slow
ONION = re.compile(r"^[a-z2-7]{56}\.onion$")
LOOPBACK = re.compile(r"^127\.0\.0\.1:(\d{1,5})$")


class PeerError(Exception):
    pass


def parse_peer(addr: str) -> tuple[str, int, bool]:
    """-> (host, port, via_tor). Only onion services and loopback test peers are accepted."""
    a = addr.strip().lower().removeprefix("http://").rstrip("/")
    if ONION.match(a):
        return a, ONION_PORT, True
    m = LOOPBACK.match(a)
    if m and 0 < int(m.group(1)) < 65536:
        return "127.0.0.1", int(m.group(1)), False
    raise PeerError("peer must be a .onion address (or 127.0.0.1:<port> for a second node on this PC)")


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise PeerError("Tor closed the connection")
        buf += chunk
    return buf


def socks5_connect(socks_port: int, host: str, port: int, timeout: float = TIMEOUT) -> socket.socket:
    """Minimal SOCKS5 CONNECT (RFC 1928, no auth) with the host name resolved by Tor."""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise PeerError("unexpected SOCKS handshake")
        h = host.encode("ascii")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
        rep = _recv_exact(s, 4)
        if rep[1] != 0:
            raise PeerError(f"Tor could not reach the peer (SOCKS error {rep[1]}) – is it online?")
        addr_len = {1: 4, 4: 16}.get(rep[3]) or _recv_exact(s, 1)[0]  # IPv4, IPv6 or length-prefixed name
        _recv_exact(s, addr_len + 2)  # bound address + port, unused
        return s
    except BaseException:
        s.close()
        raise


class Peer:
    def __init__(self, addr: str, socks_port: int | None = None):
        self.addr = addr
        self.host, self.port, self.tor = parse_peer(addr)
        self.socks_port = socks_port

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT)
        try:
            if self.tor:
                if not self.socks_port:
                    raise PeerError("Tor is not running")
                conn.sock = socks5_connect(self.socks_port, self.host, self.port)
            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers={"Content-Type": "application/json", "Host": self.host})
            r = conn.getresponse()
            data = r.read(MAX_RESPONSE + 1)
        except OSError as e:
            raise PeerError(f"peer not reachable ({type(e).__name__})") from None
        finally:
            conn.close()
        if len(data) > MAX_RESPONSE:
            raise PeerError("peer response too large")
        try:
            obj = json.loads(data)
        except ValueError:
            raise PeerError("peer sent invalid data") from None
        if r.status != 200:
            raise PeerError(f"peer refused: {obj.get('error', r.status) if isinstance(obj, dict) else r.status}")
        if not isinstance(obj, dict):
            raise PeerError("peer sent invalid data")
        return obj

    def info(self) -> dict:
        return self._request("GET", "/p2p/info")

    def blocks(self, start: int) -> list:
        b = self._request("GET", f"/p2p/blocks?from={int(start)}").get("blocks")
        if not isinstance(b, list):
            raise PeerError("peer sent invalid data")
        return b

    def send_tx(self, t: dict) -> None:
        self._request("POST", "/p2p/tx", t)


# -- server ----------------------------------------------------------------------------------
def make_p2p_server(dd: DataDir, lock, port: int = 0) -> ThreadingHTTPServer:
    """Serves this node's chain to peers. Binds to loopback; Tor forwards the onion port here."""

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "privchain", ""

        def log_message(self, *a):  # privacy: no peer logging
            pass

        def _json(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not dd.initialized:
                return self._json(409, {"error": "no chain yet"})
            url = urlparse(self.path)
            s = SQLiteStorage(dd.db, readonly=True)
            try:
                if url.path == "/p2p/info":
                    return self._json(200, {"genesis": s.get_block(0)["hash"], "height": s.height(), "version": __version__})
                if url.path == "/p2p/blocks":
                    try:
                        start = max(int(parse_qs(url.query).get("from", ["0"])[0]), 0)
                    except ValueError:
                        return self._json(400, {"error": "bad from"})
                    end = min(start + MAX_BATCH, s.height() + 1)
                    return self._json(200, {"blocks": [s.get_block(h) for h in range(start, end)]})
                return self._json(404, {"error": "not found"})
            finally:
                s.close()

        def do_POST(self):
            if urlparse(self.path).path != "/p2p/tx" or not dd.initialized:
                return self._json(404, {"error": "not found"})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._json(415, {"error": "JSON required"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_TX_BODY:
                return self._json(413, {"error": "bad size"})
            try:
                t = json.loads(self.rfile.read(length))
            except ValueError:
                return self._json(400, {"error": "invalid JSON"})
            with lock:
                s = SQLiteStorage(dd.db)
                try:
                    if s.mempool_count() >= MAX_MEMPOOL:
                        return self._json(503, {"error": "mempool full"})
                    if isinstance(t, dict) and isinstance(t.get("id"), str) and s.has_tx(t["id"]):
                        return self._json(200, {"status": "known"})
                    Blockchain(s).submit(t)
                    return self._json(200, {"status": "accepted"})
                except (ValidationError, ValueError, TypeError, KeyError) as e:
                    return self._json(400, {"error": str(e)[:200]})
                finally:
                    s.close()

        def _deny(self):
            self._json(405, {"error": "method not allowed"})

        do_PUT = do_DELETE = do_PATCH = _deny

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


# -- sync ------------------------------------------------------------------------------------
def sync(dd: DataDir, lock, peer: Peer) -> dict:
    """Pull missing blocks from `peer` and push our pending transactions to it.
    Network I/O happens outside `lock`; only appending blocks holds it."""
    info = peer.info()
    if info.get("genesis") != dd.config().get("genesis_hash"):
        raise PeerError("peer runs a different blockchain (genesis does not match)")
    received = 0
    while True:
        with lock:
            s = SQLiteStorage(dd.db)
            ours = s.height()
            s.close()
        if not isinstance(info.get("height"), int) or info["height"] <= ours:
            break
        batch = peer.blocks(ours + 1)
        if not batch:
            break
        with lock:
            s = SQLiteStorage(dd.db)
            try:
                chain = Blockchain(s)
                for b in batch:
                    if s.height() >= 0 and isinstance(b, dict) and b.get("header", {}).get("height", -1) <= s.height():
                        continue
                    try:
                        chain.accept_block(b)
                    except (ValidationError, KeyError, TypeError, AttributeError) as e:
                        raise PeerError(f"peer sent an invalid block – rejected ({e})") from None
                    received += 1
            finally:
                s.close()
        if len(batch) < MAX_BATCH:
            break
    with lock:
        s = SQLiteStorage(dd.db)
        pending, height = s.mempool(), s.height()
        s.close()
    sent = 0
    for t in pending:
        try:
            peer.send_tx(t)
            sent += 1
        except PeerError:
            pass  # peer may already have it in a block or reject it; never fatal
    return {"received": received, "sent": sent, "peer_height": info["height"], "our_height": height}


def join(dd: DataDir, peer: Peer) -> str:
    """Create a replica of the peer's chain in an empty data dir. Returns the genesis hash (to compare out of band)."""
    if dd.initialized:
        raise ValidationError("this node already has a chain")
    info = peer.info()
    first = peer.blocks(0)
    if not first or not isinstance(first[0], dict) or first[0].get("hash") != info.get("genesis"):
        raise PeerError("peer sent an inconsistent genesis block")
    dd.root.mkdir(parents=True, exist_ok=True)
    s = SQLiteStorage(dd.db)
    try:
        Blockchain.from_genesis(s, first[0])
    except (ValidationError, KeyError, TypeError) as e:
        s.close()
        dd.db.unlink()
        raise PeerError(f"invalid genesis block ({e})") from None
    s.close()
    dd.update_config(genesis_hash=first[0]["hash"], peers=[peer.addr])
    return first[0]["hash"]
