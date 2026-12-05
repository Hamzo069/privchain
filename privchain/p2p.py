"""Peer-to-peer replication of one chain.

Roles: the chain's authority (from genesis) produces blocks; other nodes replicate them and relay their own
pending transactions to peers, so the authority can include them. Every received block goes through the same
full validation as local blocks - a malicious peer can withhold data but never inject invalid data.

Transport: peers are Tor onion services ("<56 chars>.onion"). Tor encrypts end to end and the onion address
authenticates the service, so no extra TLS is needed and nobody learns IP addresses. For testing on one PC,
"127.0.0.1:<port>" peers are allowed (loopback only).

Wire protocol (HTTP/1.1 + JSON):
  GET  /p2p/info              -> {"genesis", "height", "version"}
  GET  /p2p/blocks?from=N     -> {"blocks": [...]}  (at most MAX_BATCH and MAX_RESPONSE bytes, always >= 1 block)
  POST /p2p/tx                -> submit one transaction
"""
import http.client
import json
import re
import socket
import threading
import time
from collections import deque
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
SERVER_TIMEOUT = 30  # per socket operation of one incoming connection
MAX_CONNECTIONS = 32
TX_RATE = 60  # accepted /p2p/tx submissions per minute, all peers together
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
    raise PeerError("Peer muss eine .onion-Adresse sein (oder 127.0.0.1:<port> für einen zweiten Node auf diesem PC).")


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise PeerError("Tor hat die Verbindung geschlossen.")
        buf += chunk
    return buf


def socks5_connect(socks_port: int, host: str, port: int, timeout: float = TIMEOUT) -> socket.socket:
    """Minimal SOCKS5 CONNECT (RFC 1928, no auth) with the host name resolved by Tor."""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            raise PeerError("Unerwarteter SOCKS-Handshake.")
        h = host.encode("ascii")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
        rep = _recv_exact(s, 4)
        if rep[1] != 0:
            raise PeerError(f"Tor erreicht den Peer nicht (SOCKS-Fehler {rep[1]}) – ist er online?")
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
                    raise PeerError("Tor läuft nicht.")
                conn.sock = socks5_connect(self.socks_port, self.host, self.port)
            host = self.host if self.tor else f"{self.host}:{self.port}"
            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers={"Content-Type": "application/json", "Host": host})
            r = conn.getresponse()
            data = r.read(MAX_RESPONSE + 1)
        except (OSError, http.client.HTTPException) as e:
            raise PeerError(f"Peer nicht erreichbar ({type(e).__name__}).") from None
        finally:
            conn.close()
        if len(data) > MAX_RESPONSE:
            raise PeerError("Antwort des Peers zu groß.")
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            raise PeerError("Peer hat ungültige Daten gesendet.") from None
        if r.status != 200:
            raise PeerError(f"Peer hat abgelehnt: {obj.get('error', r.status) if isinstance(obj, dict) else r.status}")
        if not isinstance(obj, dict):
            raise PeerError("Peer hat ungültige Daten gesendet.")
        return obj

    def info(self) -> dict:
        return self._request("GET", "/p2p/info")

    def blocks(self, start: int) -> list:
        b = self._request("GET", f"/p2p/blocks?from={int(start)}").get("blocks")
        if not isinstance(b, list):
            raise PeerError("Peer hat ungültige Daten gesendet.")
        return b

    def send_tx(self, t: dict) -> None:
        self._request("POST", "/p2p/tx", t)


# -- server ----------------------------------------------------------------------------------
class _Server(ThreadingHTTPServer):
    """Refuses (503) connections beyond MAX_CONNECTIONS instead of starting unbounded threads."""

    def __init__(self, *a):
        super().__init__(*a)
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def make_p2p_server(dd: DataDir, lock, port: int = 0, own_onion=lambda: None) -> ThreadingHTTPServer:
    """Serves this node's chain to peers. Binds to loopback; Tor forwards the onion port here.
    own_onion: returns this node's onion address once known (for the Host check)."""
    accepted = deque()  # times of accepted /p2p/tx submissions, guarded by `lock`

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "privchain", ""
        timeout = SERVER_TIMEOUT

        def _host_ok(self) -> bool:
            # DNS rebinding: a browser page must not reach us under a foreign host name via the loopback port
            allowed = {f"127.0.0.1:{self.server.server_address[1]}"}
            if onion := own_onion():
                allowed |= {onion, f"{onion}:{ONION_PORT}"}
            if (self.headers.get("Host") or "").strip().lower() in allowed:
                return True
            self._json(403, {"error": "Host nicht erlaubt."})
            return False

        def log_message(self, *a):  # privacy: no peer logging
            pass

        def _json(self, status, obj):
            body = _encode(obj)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            for i in range(0, len(body), 65536):  # the socket timeout covers one write, not all 8 MiB over Tor
                self.wfile.write(body[i:i + 65536])

        def do_GET(self):
            if not self._host_ok():
                return
            if not dd.initialized:
                return self._json(409, {"error": "Noch keine Blockchain."})
            url = urlparse(self.path)
            s = SQLiteStorage(dd.db, readonly=True)
            try:
                if url.path == "/p2p/info":
                    return self._json(200, {"genesis": s.get_block(0)["hash"], "height": s.height(), "version": __version__})
                if url.path == "/p2p/blocks":
                    try:
                        start = max(int(parse_qs(url.query).get("from", ["0"])[0]), 0)
                    except ValueError:
                        return self._json(400, {"error": "Ungültiger from-Wert."})
                    blocks, size = [], 64
                    for h in range(start, min(start + MAX_BATCH, s.height() + 1)):
                        b = s.get_block(h)
                        size += len(_encode(b)) + 1
                        if blocks and size > MAX_RESPONSE:
                            break
                        blocks.append(b)
                    return self._json(200, {"blocks": blocks})
                return self._json(404, {"error": "Nicht gefunden."})
            finally:
                s.close()

        def do_POST(self):
            if not self._host_ok():
                return
            if urlparse(self.path).path != "/p2p/tx" or not dd.initialized:
                return self._json(404, {"error": "Nicht gefunden."})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._json(415, {"error": "JSON erforderlich."})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_TX_BODY:
                return self._json(413, {"error": "Ungültige Größe."})
            try:
                t = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError):
                return self._json(400, {"error": "Ungültiges JSON."})
            with lock:
                s = SQLiteStorage(dd.db)
                try:
                    if s.mempool_count() >= MAX_MEMPOOL:
                        return self._json(503, {"error": "Mempool voll."})
                    if isinstance(t, dict) and isinstance(t.get("id"), str) and s.has_tx(t["id"]):
                        return self._json(200, {"status": "known"})
                    now = time.monotonic()
                    while accepted and accepted[0] < now - 60:
                        accepted.popleft()
                    if len(accepted) >= TX_RATE:
                        return self._json(429, {"error": "Zu viele Transaktionen – versuch es später noch einmal."})
                    Blockchain(s).submit(t)
                    accepted.append(now)
                    return self._json(200, {"status": "accepted"})
                except (ValidationError, ValueError, TypeError, KeyError, RecursionError) as e:
                    return self._json(400, {"error": str(e)[:200]})
                finally:
                    s.close()

        def _deny(self):
            self._json(405, {"error": "Methode nicht erlaubt."})

        do_PUT = do_DELETE = do_PATCH = _deny

    return _Server(("127.0.0.1", port), Handler)


def _encode(obj) -> bytes:
    # compact UTF-8: a block within MAX_BLOCK_BYTES (canonical) always fits into MAX_RESPONSE
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


# -- sync ------------------------------------------------------------------------------------
def sync(dd: DataDir, lock, peer: Peer) -> dict:
    """Pull missing blocks from `peer` and push our pending transactions to it.
    Network I/O happens outside `lock`; only appending blocks holds it."""
    info = peer.info()
    if info.get("genesis") != dd.config().get("genesis_hash"):
        raise PeerError("Peer nutzt eine andere Blockchain (Genesis-Block passt nicht).")
    received = 0
    while True:
        with lock:
            s = SQLiteStorage(dd.db)
            ours = s.height()
            s.close()
        if not isinstance(info.get("height"), int) or info["height"] <= ours:
            break
        batch = peer.blocks(ours + 1)
        with lock:
            s = SQLiteStorage(dd.db)
            try:
                chain = Blockchain(s)
                for i, b in enumerate(batch):
                    if b["header"]["height"] != ours + 1 + i:
                        raise PeerError("Peer hat Blöcke in falscher Reihenfolge gesendet.")
                    if b["header"]["height"] <= s.height():
                        continue  # a concurrent sync stored it meanwhile
                    chain.accept_block(b)
                    received += 1
                if s.height() <= ours:  # every round must make progress, so a lying peer cannot keep us looping
                    raise PeerError("Peer hat keine neuen Blöcke gesendet.")
            except PeerError:
                raise
            except Exception as e:  # anything a peer's data can trigger becomes PeerError, never a crash
                raise PeerError(f"Peer hat einen ungültigen Block gesendet – abgelehnt ({str(e)[:200] or type(e).__name__}).") from None
            finally:
                s.close()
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
        raise ValidationError("Dieser Node hat bereits eine Blockchain.")
    info = peer.info()
    first = peer.blocks(0)
    if not first or not isinstance(first[0], dict) or first[0].get("hash") != info.get("genesis"):
        raise PeerError("Peer hat einen widersprüchlichen Genesis-Block gesendet.")
    dd.root.mkdir(parents=True, exist_ok=True)
    s = SQLiteStorage(dd.db)
    try:
        Blockchain.from_genesis(s, first[0])
    except Exception as e:  # any malformed peer data
        s.close()
        dd.db.unlink()
        raise PeerError(f"Ungültiger Genesis-Block ({e}).") from None
    s.close()
    dd.update_config(genesis_hash=first[0]["hash"], peers=[peer.addr])
    return first[0]["hash"]
