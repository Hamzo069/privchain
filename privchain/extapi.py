"""Loopback HTTP API for external apps on this PC (e.g. CIVITAS), protected by an API key.

Security properties:
  * binds to 127.0.0.1 only, rejects foreign Host headers (DNS rebinding)
  * every request needs `Authorization: Bearer <key>`; only the SHA-256 of the key is stored
  * key check and action run under WriteApi.lock, so a deleted key stops working at once
  * writes only with the wallet password remembered in dev mode – never a password over this API
  * JSON only, no CORS headers, no static files, no logging, no tracebacks
"""
import hashlib
import hmac
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import __version__, certs, notary
from .chain import Blockchain
from .explorer import JOIN_PENDING_MSG, MAX_BODY, LocalServer, SECURITY_HEADERS, ValidationError, _str, anchor_info
from .storage import SQLiteStorage
from .wallet import Wallet

DEFAULT_PORT = 8766
KEY_PREFIX = "pck_"


def key_hash(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()


class Locked(Exception):
    """Wallet password not held in dev mode."""


class ExtApi:
    def __init__(self, write):
        self.w, self.dd = write, write.dd

    def authorized(self, header: str) -> bool:
        stored = self.dd.config().get("ext_key_sha256")
        if not stored or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(key_hash(header[len("Bearer "):]), stored)

    def handle(self, method: str, path: str, auth: str, body: dict):
        url = urlparse(path)
        path = url.path
        with self.w.lock:  # auth inside the lock: a key deleted meanwhile is refused
            if not self.authorized(auth):
                return 401, {"error": "unauthorized"}
            route = {("GET", "/ext/v1/status"): self.status, ("POST", "/ext/v1/cert/issue"): self.cert_issue,
                     ("POST", "/ext/v1/cert/revoke"): self.cert_revoke,
                     ("POST", "/ext/v1/cert/verify"): self.w.cert_verify,
                     ("POST", "/ext/v1/notarize"): self.notarize}.get((method, path))
            m = re.fullmatch(r"/ext/v1/notary/([0-9a-f]{64})", path)
            if method == "GET" and m:
                route, body = self.notary, {"sha256": m.group(1), "salt": parse_qs(url.query).get("salt", [None])[0]}
            if route is None:
                return 404, {"error": "Nicht gefunden."}
            if route in (self.cert_issue, self.cert_revoke, self.notarize) and self.dd.join_pending:
                return 409, {"error": JOIN_PENDING_MSG}
            try:
                return self.w._call(route, body)
            except Locked:
                return 423, {"error": "locked"}

    def _wallet_body(self, b: dict) -> dict:
        """Request body with the remembered wallet password; any password sent by the client is dropped."""
        pw = self.w._dev["wallet_password"]
        if pw is None:
            raise Locked
        return {**{k: v for k, v in b.items() if not k.endswith("password")}, "wallet_password": pw}

    def status(self, b):
        out = {"version": __version__, "height": None, "genesis": None, "node_ready": self.dd.initialized,
               "wallet_ready": self.w._dev["wallet_password"] is not None,
               "auto_blocks": bool(self.dd.config().get("auto_blocks"))}
        if self.dd.initialized:
            s = SQLiteStorage(self.dd.db, readonly=True)
            try:
                out["height"] = s.height()
                out["genesis"] = s.get_block(0)["hash"] if out["height"] >= 0 else None
            finally:
                s.close()
        return out

    def cert_issue(self, b):
        b = self._wallet_body(b)
        details = b.get("details") or ""
        if not isinstance(details, str):
            raise ValidationError("details muss Text sein.")
        wallet, s = Wallet.load(self.dd.user_wallet, b["wallet_password"]), self.w._store()
        try:  # no PDF/JSON exports here: the caller gets the document and stores it itself
            doc = certs.issue(Blockchain(s), wallet, self.dd.certs, b.get("issuer_name") or "PrivChain",
                              _str(b, "title"), _str(b, "holder"), details)
        finally:
            s.close()
        return {"tx": doc["tx"], "doc": doc}

    def cert_revoke(self, b):
        return self.w.cert_revoke(self._wallet_body(b))

    def notarize(self, b):
        bitcoin = b.get("bitcoin", False)
        if not isinstance(bitcoin, bool):
            raise ValidationError("bitcoin muss true oder false sein.")
        out = self.w.notarize({**self._wallet_body(b), "again": True})  # D5: 1.12 contract, duplicates allowed
        if bitcoin:
            try:  # the notarization stands even if the calendars are unreachable
                out["bitcoin"] = {"state": "pending", **self.w.anchor({"sha256": b["sha256"]})}
            except Exception as e:  # noqa: BLE001 – report, never fail the notarization
                out["bitcoin"] = {"state": "error", "error": str(e) or type(e).__name__}
        return out

    def notary(self, b):
        sha = b["sha256"]
        records = []
        if self.dd.initialized:
            s = SQLiteStorage(self.dd.db, readonly=True)
            try:
                records = [(t, h, s.get_block(h)["header"]["timestamp"] if h is not None else None)
                           for t, h in notary.lookup(s, self.dd.notary, sha, b.get("salt"))]
            finally:
                s.close()
        confirmed = [r for r in records if r[1] is not None]
        t, h, ts = (confirmed or records or [(None, None, None)])[0]
        return {"found": t is not None, "confirmed": h is not None, "height": h,
                "time": ts if h is not None else (t["timestamp"] if t else None),
                "tx": t["id"] if t else None, "bitcoin": anchor_info(self.dd, sha)}


def make_ext_handler(api: ExtApi, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "privchain"
        sys_version = ""

        def log_message(self, *args):  # privacy: no access log
            pass

        def _json(self, status, obj):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _run(self, method, body):
            try:
                status, obj = api.handle(method, self.path, self.headers.get("Authorization", ""), body)
            except Exception as e:  # never leak a traceback
                status, obj = 500, {"error": type(e).__name__}
            self._json(status, obj)

        def do_GET(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self._json(403, {"error": "Host nicht erlaubt."})
            self._run("GET", {})

        def do_POST(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self._json(403, {"error": "Host nicht erlaubt."})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._json(415, {"error": "JSON erforderlich."})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                return self._json(413, {"error": "Anfrage zu groß."})
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "Ungültiges JSON."})
            self._run("POST", body)

        def _deny(self):
            self._json(405, {"error": "Methode nicht erlaubt."})

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _deny

    return Handler


def make_ext_server(write, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    srv = LocalServer(("127.0.0.1", port), None)  # loopback only, never configurable
    srv.RequestHandlerClass = make_ext_handler(ExtApi(write), srv.server_address[1])
    return srv
