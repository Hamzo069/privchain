"""Peer-to-peer replication of one chain.

Roles: the chain's authority (from genesis) produces blocks; other nodes replicate them and relay their own
pending transactions to peers, so the authority can include them. Every received block goes through the same
full validation as local blocks - a malicious peer can withhold data but never inject invalid data.

Transport: peers are Tor onion services ("<56 chars>.onion"). Tor encrypts end to end and the onion address
authenticates the service, so no extra TLS is needed and nobody learns IP addresses. For testing on one PC,
"127.0.0.1:<port>" peers are allowed (loopback only).

Wire protocol (HTTP/1.1 + JSON), version PROTOCOL; clients send `X-PrivChain-Protocol: <n>` on every request:
  GET  /p2p/info              -> {"genesis", "height", "tip", "protocol"}  (no app version: no fingerprinting)
  GET  /p2p/blocks?from=N     -> {"blocks": [...]}  (at most MAX_BATCH and MAX_RESPONSE bytes, always >= 1 block)
  POST /p2p/tx                -> submit one transaction
Responses carry no Date and no Server header. A client without the protocol header is protocol 1 (1.8-1.11);
it gets 426 for a block batch that contains a v2 transaction.

Spam limit: Tor prepends `PROXY TCP6 <src> ...` (HiddenServiceExportCircuitID haproxy); the last 32 bits of <src>
are the circuit id. Accepted /p2p/tx are limited per circuit (TX_RATE_PER_CIRCUIT) and in total (TX_RATE). A new
circuit is cheap, so this only keeps one peer from starving the others; TX_RATE and MAX_MEMPOOL stay the real bound.

Interface for the relay (privacy network): `Peer(addr, socks_port).send_tx(t, isolation=<random str>)` opens its
own Tor circuit per distinct `isolation` (SOCKS5 user/pass auth, Tor IsolateSOCKSAuth); `Peer.info()["protocol"]`
tells whether the peer understands v2 transactions (>= 2); `sync()` raises `ForkConflict` for a divergent chain.
"""
import http.client
import ipaddress
import json
import re
import socket
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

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
TX_RATE = 60  # accepted /p2p/tx submissions per minute, all peers together (ceiling)
TX_RATE_PER_CIRCUIT = 10  # accepted /p2p/tx submissions per minute per Tor circuit
PROTOCOL = 2
PROTOCOL_HEADER = "X-PrivChain-Protocol"
OUTDATED = "Teilnehmer muss aktualisieren: Diese Blockchain enthält Transaktionen im Format v2 (PrivChain 1.12 oder neuer)."
ONION = re.compile(r"^[a-z2-7]{56}\.onion$")
LOOPBACK = re.compile(r"^127\.0\.0\.1:(\d{1,5})$")


class PeerError(Exception):
    status: int | None = None  # HTTP status when the peer answered with an error, else None (not reachable)


class ForkConflict(PeerError):
    """Peer and this node hold different blocks at the same height. No automatic reorg: the user decides."""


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


def socks5_connect(socks_port: int, host: str, port: int, timeout: float = TIMEOUT,
                   isolation: str | None = None) -> socket.socket:
    """Minimal SOCKS5 CONNECT (RFC 1928) with the host name resolved by Tor. With `isolation`, authenticates with
    user/pass = isolation (RFC 1929); Tor puts each distinct credential on its own circuit (IsolateSOCKSAuth)."""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        if isolation is None:
            s.sendall(b"\x05\x01\x00")
            if _recv_exact(s, 2) != b"\x05\x00":
                raise PeerError("Unerwarteter SOCKS-Handshake.")
        else:
            cred = isolation.encode()
            if not 0 < len(cred) < 256:
                raise ValueError("isolation must be 1..255 bytes")
            s.sendall(b"\x05\x01\x02")
            if _recv_exact(s, 2) != b"\x05\x02":
                raise PeerError("Unerwarteter SOCKS-Handshake.")
            s.sendall(b"\x01" + bytes([len(cred)]) + cred + bytes([len(cred)]) + cred)
            if _recv_exact(s, 2)[1] != 0:
                raise PeerError("Tor hat die SOCKS-Anmeldung abgelehnt.")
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

    def _request(self, method: str, path: str, body: dict | None = None, isolation: str | None = None) -> dict:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=TIMEOUT)
        try:
            if self.tor:
                if not self.socks_port:
                    raise PeerError("Tor läuft nicht.")
                conn.sock = socks5_connect(self.socks_port, self.host, self.port, isolation=isolation)
            host = self.host if self.tor else f"{self.host}:{self.port}"
            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers={"Content-Type": "application/json", "Host": host,
                                  PROTOCOL_HEADER: str(PROTOCOL)})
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
            e = PeerError(f"Peer hat abgelehnt: {obj.get('error', r.status) if isinstance(obj, dict) else r.status}")
            e.status = r.status
            raise e
        if not isinstance(obj, dict):
            raise PeerError("Peer hat ungültige Daten gesendet.")
        return obj

    def info(self) -> dict:
        i = self._request("GET", "/p2p/info")
        i.setdefault("protocol", 1)  # 1.8-1.11 send no protocol number
        return i

    def blocks(self, start: int) -> list:
        b = self._request("GET", f"/p2p/blocks?from={int(start)}").get("blocks")
        if not isinstance(b, list):
            raise PeerError("Peer hat ungültige Daten gesendet.")
        return b

    def send_tx(self, t: dict, isolation: str | None = None) -> None:
        self._request("POST", "/p2p/tx", t, isolation)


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
    per_circuit: dict[int, deque] = {}  # circuit id -> times, guarded by `lock`

    class Handler(BaseHTTPRequestHandler):
        timeout = SERVER_TIMEOUT
        circuit = "local"

        def handle(self):
            try:  # Tor's PROXY line comes first on the connection, before any peer data
                if self.rfile.peek(6)[:6] == b"PROXY ":
                    self.circuit = _circuit_id(self.rfile.readline(108))
            except (OSError, ValueError):
                return  # broken PROXY line: drop the connection
            super().handle()

        def send_response(self, code, message=None):  # no Date/Server header: nothing to fingerprint
            self.log_request(code)
            self.send_response_only(code, message)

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
                    height = s.height()
                    return self._json(200, {"genesis": s.get_block(0)["hash"], "height": height,
                                            "tip": s.get_block(height)["hash"], "protocol": PROTOCOL})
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
                    if _client_protocol(self.headers) < 2 and any(t.get("version") != 1 for b in blocks for t in b["txs"]):
                        return self._json(426, {"error": OUTDATED})  # lenient gate: v1-only batches still served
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
                    for q in (accepted, *per_circuit.values()):
                        while q and q[0] < now - 60:
                            q.popleft()
                    for c in [c for c, q in per_circuit.items() if not q]:
                        del per_circuit[c]  # at most TX_RATE circuits stay tracked
                    mine = per_circuit.get(self.circuit, ())
                    if len(accepted) >= TX_RATE or len(mine) >= TX_RATE_PER_CIRCUIT:
                        return self._json(429, {"error": "Zu viele Transaktionen – versuch es später noch einmal."})
                    Blockchain(s).submit(t)
                    accepted.append(now)
                    # no PROXY line (loopback peer, or system Tor < 0.4.1 without circuit ids): global ceiling only
                    if self.circuit != "local":
                        per_circuit.setdefault(self.circuit, deque()).append(now)
                    return self._json(200, {"status": "accepted"})
                except (ValidationError, ValueError, TypeError, KeyError, RecursionError) as e:
                    return self._json(400, {"error": str(e)[:200]})
                finally:
                    s.close()

        def _deny(self):
            self._json(405, {"error": "Methode nicht erlaubt."})

        do_PUT = do_DELETE = do_PATCH = _deny

    return _Server(("127.0.0.1", port), Handler)


def _circuit_id(line: bytes) -> int:
    """`PROXY TCP6 <src> <dst> <sport> <dport>` line from Tor -> circuit id (last 32 bits of <src>)."""
    parts = line.decode("ascii").split()
    if len(parts) != 6 or parts[1] != "TCP6":
        raise ValueError("bad PROXY line")
    return int(ipaddress.IPv6Address(parts[2])) & 0xFFFFFFFF


def _client_protocol(headers) -> int:
    try:
        return int(headers.get(PROTOCOL_HEADER, "1"))
    except ValueError:
        return 1


def _encode(obj) -> bytes:
    # compact UTF-8: a block within MAX_BLOCK_BYTES (canonical) always fits into MAX_RESPONSE
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


# -- sync ------------------------------------------------------------------------------------
def _open_same(dd: DataDir, genesis) -> SQLiteStorage:
    """Open chain.db for sync only if it is still the chain the sync started on. A stop() that timed out
    must not let an old sync recreate an empty chain.db after join_cancel or write into a restored chain."""
    if not dd.db.exists() or dd.config().get("genesis_hash") != genesis:
        raise PeerError("Daten wurden während des Abgleichs ersetzt – Abgleich abgebrochen.")
    return SQLiteStorage(dd.db)


def sync(dd: DataDir, lock, peer: Peer) -> dict:
    """Pull missing blocks from `peer` (pending transactions are relayed separately, see relay.py).
    Network I/O happens outside `lock`; only appending blocks holds it."""
    info = peer.info()
    genesis = dd.config().get("genesis_hash")
    if info.get("genesis") != genesis:
        raise PeerError("Peer nutzt eine andere Blockchain (Genesis-Block passt nicht).")
    received = 0
    while True:
        with lock:
            s = _open_same(dd, genesis)
            ours = s.height()
            s.close()
        if not isinstance(info.get("height"), int) or info["height"] <= ours:
            if isinstance(info.get("height"), int) and isinstance(info.get("tip"), str) and info["height"] >= 0:
                with lock:
                    s = _open_same(dd, genesis)
                    mine = s.get_block(info["height"])
                    s.close()
                if mine and mine["hash"] != info["tip"]:
                    raise _fork(info["height"])
            break
        batch = peer.blocks(ours + 1)
        with lock:
            s = _open_same(dd, genesis)
            try:
                chain = Blockchain(s)
                st = chain.state()  # once per batch: accept_block advances it, no chain replay per block
                with s.batch():
                    for i, b in enumerate(batch):
                        if b["header"]["height"] != ours + 1 + i:
                            raise PeerError("Peer hat Blöcke in falscher Reihenfolge gesendet.")
                        if b["header"]["height"] <= s.height():
                            continue  # a concurrent sync stored it meanwhile
                        if i == 0 and b["header"]["prev_hash"] != s.get_block(s.height())["hash"]:
                            raise _fork(s.height())
                        chain.accept_block(b, st)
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
        s = _open_same(dd, genesis)
        height = s.height()
        s.close()
    # own pending txs are sent by relay.Relay, one by one with delay and own circuit; "sent" stays for old callers
    return {"received": received, "sent": 0, "peer_height": info["height"], "our_height": height}


def _fork(height: int) -> ForkConflict:
    return ForkConflict(f"Abweichende Kette: Peer und dieser Node haben bei Höhe {height} unterschiedliche Blöcke.")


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
