"""Local, read-only block explorer (stdlib HTTP server).

Security properties:
  * binds to loopback only; refuses other addresses
  * rejects foreign Host headers (DNS-rebinding protection)
  * read-only by default: database opened in SQLite read-only mode, only GET is served
  * write actions (desktop app only) require a random per-session token in the
    X-PrivChain-Token header. A custom header cannot be sent cross-origin without a CORS
    preflight, which this server never grants -> no CSRF from other websites.
  * no external resources (strict CSP), no cookies, no logging of request details
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, anchor, backup, certs, node, notary, p2p, report, tokens, updater
from . import tx as txm
from .chain import Blockchain, ValidationError
from .crypto import CryptoError
from .ledger import LedgerError
from .node import DataDir
from .storage import SQLiteStorage, StorageError, integrity_cached
from .wallet import Wallet, WalletError, check_words, new_words, show_words

JOIN_PENDING_MSG = "Erst den Genesis-Hash bestätigen."
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css"), "/icon.png": ("icon.png", "image/png"),
          "/favicon.ico": ("icon.png", "image/png"),
          "/jsQR.js": ("jsQR.js", "text/javascript")}  # vendored jsqr@1.4.0, hash pinned in tests
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_BODY = 64 * 1024
USER_ERRORS = (ValidationError, WalletError, CryptoError, StorageError, txm.TxError,
               updater.UpdateError, anchor.AnchorError, LedgerError, p2p.PeerError, FileExistsError,
               backup.RestoreError)
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def block_summary(b: dict) -> dict:
    h = b["header"]
    return {"height": h["height"], "hash": b["hash"], "timestamp": h["timestamp"], "tx_count": h["tx_count"]}


def tx_view(t: dict, height) -> dict:
    return {"tx": t, "status": "confirmed" if height is not None else "pending", "block_height": height,
            "signature_valid": txm.signature_valid(t), "sender_address": txm.address(t["sender"]),
            "encrypted": isinstance(t.get("payload"), dict) and "sealed" in t["payload"],
            "notary_sha256": t["payload"].get("sha256") if t.get("type") == "notary" else None,
            "notary_commit": t["payload"].get("commit") if t.get("type") == "notary" else None,
            "token": t["payload"] if t.get("type") in ("token_create", "transfer") else None}


def notary_record(s, t: dict, height, salt: str | None = None) -> dict:
    return {"tx_id": t["id"], "status": "confirmed" if height is not None else "pending", "block_height": height,
            "block_timestamp": s.get_block(height)["header"]["timestamp"] if height is not None else None,
            "tx_timestamp": t["timestamp"], "signature_valid": txm.signature_valid(t), "version": t["version"],
            "salt": salt}


def notary_records(s, dd: DataDir, file_sha256: str, salt: str | None = None) -> list[dict]:
    """v1 records by the bare hash, v2 records by the local salt store and the optional given salt."""
    known = notary.salts(dd.notary, file_sha256, salt)
    return [notary_record(s, t, h, notary.salt_of(t, file_sha256, known))
            for t, h in notary.lookup(s, dd.notary, file_sha256, salt)]


def anchor_info(dd: DataDir, file_sha256: str) -> dict | None:
    data = anchor.AnchorStore(dd.ots).get(file_sha256)
    if data is None:
        return None
    try:
        return {**anchor.info(data), "verification": anchor.AnchorStore(dd.ots).get_verification(file_sha256)}
    except anchor.AnchorError:
        return {"file_sha256": file_sha256, "error": "Nachweisdatei beschädigt."}


class Conflict(ValidationError):
    """HTTP 409 with extra JSON fields (e.g. the existing notarizations)."""

    def __init__(self, msg: str, **extra):
        super().__init__(msg)
        self.extra = extra


class Api:
    def __init__(self, data_dir: DataDir, network=None, write=None):
        self.dd, self.network, self.write = data_dir, network, write

    def _store(self):
        return SQLiteStorage(self.dd.db, readonly=True)

    def _network_summary(self) -> dict:
        if not self.network or self.network.state == "off":
            return {"mode": "local-only", "peers": 0, "nodes": 1}
        peers = self.network.status()["peers"]
        return {"mode": "tor" if self.network.use_tor else "local-test", "state": self.network.state,
                "peers": len(peers), "nodes": 1 + sum(1 for p in peers if p.get("ok"))}

    def handle(self, path: str, query: dict):
        """Returns (status, payload)."""
        if self.write is not None and self.write.restoring:  # the database files are being swapped
            return 409, {"error": "Wiederherstellung läuft – bitte gleich noch einmal versuchen."}
        if not self.dd.initialized:
            if path == "/api/status":
                return 200, {"initialized": False, "version": __version__}
            return 409, {"error": "Blockchain ist noch nicht eingerichtet."}
        s = self._store()
        try:
            chain, pinned = Blockchain(s), self.dd.config().get("genesis_hash")
            if path == "/api/status":
                height = s.height()
                v = chain.validation(pinned)  # cached; a full check runs at app start and on the button
                latest = s.get_block(height) if height >= 0 else None
                return 200, {
                    "initialized": True, "version": __version__, "height": height, "blocks": height + 1,
                    "transactions": s.tx_count(), "pending": s.mempool_count(),
                    "genesis_hash": chain.genesis["hash"] if height >= 0 else None,
                    "genesis_pinned": pinned, "join_pending": self.dd.join_pending,
                    "validated": {k: v[k] for k in ("ok", "cached", "full_checked_at")},
                    "latest": block_summary(latest) if latest else None,
                    "consensus": "Proof of Authority (single local authority)",
                    "network": self._network_summary(),
                    "authority": self.dd.node_key.exists(),
                    "database": {"engine": "SQLite", "schema_version": s.schema_version(),
                                 "size_bytes": s.size_bytes(), "integrity": integrity_cached(s)},
                    "tx_types": txm.registered_types(),
                }
            if path == "/api/validate":
                if query.get("full", [""])[0] == "1":  # button "Vollständig prüfen": every block + whole DB file
                    return 200, {**chain.validate_chain(pinned), "cached": False, "full_checked_at": int(time.time()),
                                 "integrity": integrity_cached(s, refresh=True)}
                return 200, {**chain.validation(pinned), "integrity": integrity_cached(s)}
            if path == "/api/blocks":
                limit = min(max(_int(query, "limit", 20), 1), 100)
                before = min(_int(query, "before", s.height() + 1), s.height() + 1)
                heights = range(before - 1, max(before - limit, 0) - 1, -1)
                return 200, {"blocks": [block_summary(s.get_block(h)) for h in heights]}
            m = re.fullmatch(r"/api/block/(\d{1,12}|[0-9a-f]{64})", path)
            if m:
                key = m.group(1)
                b = s.get_block_by_hash(key) if HEX64.match(key) else s.get_block(int(key))
                if b is None:
                    return 404, {"error": "Block nicht gefunden."}
                b = dict(b)
                b["txs"] = [{"id": t["id"], "type": t["type"], "timestamp": t["timestamp"]} for t in b["txs"]]
                return 200, b
            m = re.fullmatch(r"/api/notary/([0-9a-f]{64})", path)
            if m:
                return 200, {"sha256": m.group(1), "chain_valid": chain.validation(pinned)["ok"],
                             "records": notary_records(s, self.dd, m.group(1), query.get("salt", [None])[0]),
                             "anchor": anchor_info(self.dd, m.group(1))}
            if path == "/api/tokens":
                return 200, {"tokens": tokens.token_list(s)}
            m = re.fullmatch(r"/api/address/((?i:pc1[0-9a-f]{40}))", path)
            if m:
                addr = tokens.normalize_address(m.group(1))
                return 200, {"address": addr, "balances": tokens.address_balances(s, addr)}
            if path == "/api/anchors":
                return 200, {"anchors": [anchor_info(self.dd, h) for h in anchor.AnchorStore(self.dd.ots).all()]}
            m = re.fullmatch(r"/api/tx/([0-9a-f]{64})", path)
            if m:
                found = s.get_tx(m.group(1))
                return (404, {"error": "Transaktion nicht gefunden."}) if found is None else (200, tx_view(*found))
            return 404, {"error": "Nicht gefunden."}
        finally:
            s.close()


class WriteApi:
    """Mutating actions for the desktop app. All calls are serialized by one lock."""

    def __init__(self, data_dir: DataDir, backup_root: Path, on_install=None, export_dir: Path | None = None,
                 open_folder=None, network=None):
        self.dd, self.backup_root, self.on_install = data_dir, Path(backup_root), on_install
        self.export_dir = Path(export_dir) if export_dir else self.backup_root.parent / "Nachweise"
        self.open_folder = open_folder
        self.anchors = anchor.AnchorStore(data_dir.ots)
        self.lock = threading.Lock()
        self._pending_update = None
        self.network = network  # set by the app; None = networking unavailable
        # dev mode ("Entwicklermodus"): passwords remembered in RAM only, read/written under self.lock.
        # shortcut: Python strings can't be wiped securely (copies may linger in RAM until overwritten),
        # upgrade to an OS keyring or mlock'ed bytearray if dev mode is ever offered to end users.
        self._dev = {"wallet_password": None, "node_password": None}
        self._ext_srv, self._ext_error = None, None  # loopback server for external apps (privchain.extapi)
        self._auto = {"last_run": None, "last_block": None, "last_error": None}
        self._ots_thread = None  # background "update all" of OpenTimestamps proofs
        self.restoring = False  # read API answers 409 while a restore swaps the files

    def handle(self, path: str, body: dict):
        # network actions can take a minute over Tor and lock internally only while writing
        unlocked = {"/api/net/status": self.net_status, "/api/net/enable": self.net_enable,
                    "/api/net/peer": self.net_peer, "/api/net/sync": self.net_sync, "/api/join": self.join,
                    "/api/join/confirm": self.join_confirm, "/api/join/cancel": self.join_cancel}.get(path)
        if unlocked:
            return self._call(unlocked, body)
        with self.lock:
            fn = {"/api/init": self.init, "/api/tx": self.add_tx, "/api/block": self.block,
                  "/api/decrypt": self.decrypt, "/api/notarize": self.notarize,
                  "/api/anchor": self.anchor, "/api/anchor/refresh": self.anchor_refresh,
                  "/api/anchor/verify": self.anchor_verify, "/api/export": self.export,
                  "/api/anchor/open-folder": self.anchor_open, "/api/backup": self.backup,
                  "/api/backup/now": self.backup_now,
                  "/api/words/show": self.words_show, "/api/words/setup": self.words_setup,
                  "/api/words/recover": self.words_recover,
                  "/api/token/create": self.token_create, "/api/token/send": self.token_send,
                  "/api/token/receive": self.token_receive, "/api/token/balances": self.token_balances,
                  "/api/cert/issue": self.cert_issue, "/api/cert/revoke": self.cert_revoke,
                  "/api/cert/verify": self.cert_verify, "/api/cert/issued": self.cert_issued,
                  "/api/cert/delete-local": self.cert_delete_local,
                  "/api/settings": self.settings, "/api/update/check": self.update_check,
                  "/api/update/install": self.update_install, "/api/password": self.password,
                  "/api/dev/enable": self.dev_enable, "/api/dev/lock": self.dev_lock,
                  "/api/dev/status": self.dev_status, "/api/extkey/status": self.extkey_status,
                  "/api/extkey/create": self.extkey_create, "/api/extkey/delete": self.extkey_delete,
                  "/api/restore/check": self.restore_check, "/api/restore": self.restore}.get(path)
            if fn and self.dd.join_pending:  # a reload must not skip the genesis comparison
                return 409, {"error": JOIN_PENDING_MSG, "join_pending": self.dd.join_pending}
            return self._call(fn, body) if fn else (404, {"error": "Nicht gefunden."})

    @staticmethod
    def _call(fn, body):
        try:
            return 200, fn(body)
        except Conflict as e:
            return 409, {"error": str(e), **e.extra}
        except USER_ERRORS as e:
            return 400, {"error": str(e)}
        except OSError as e:  # network errors during update etc.
            return 502, {"error": f"{type(e).__name__}: {e}"}

    def _store(self):
        if not self.dd.initialized:
            raise ValidationError("Blockchain ist noch nicht eingerichtet.")
        return SQLiteStorage(self.dd.db)

    # -- dev mode ---------------------------------------------------------------
    def _pw(self, b, name):
        """Password from the request; in dev mode the remembered one if the request has none."""
        return _str(b, name) if b.get(name) or not self._dev[name] else self._dev[name]

    def dev_status(self, b):
        w, n = self._dev["wallet_password"] is not None, self._dev["node_password"] is not None
        return {"dev_mode": w or n, "wallet": w, "node": n}

    def dev_enable(self, b):
        """Verify every given password against its key file first; store only if all are right."""
        given = {k: _str(b, k) for k in self._dev if b.get(k)}
        if not given:
            raise ValidationError("wallet_password oder node_password erforderlich.")
        for k, pw in given.items():
            Wallet.load(self.dd.user_wallet if k == "wallet_password" else self.dd.node_key, pw)
        self._dev.update(given)
        return self.dev_status(b)

    def dev_lock(self, b):
        self._dev.update(wallet_password=None, node_password=None)
        return self.dev_status(b)

    def password(self, b):
        """Change a password: {"which": "wallet"|"node", "<which>_password": current, "new_password"}."""
        which = b.get("which")
        if which not in ("wallet", "node"):
            raise ValidationError("which muss 'wallet' oder 'node' sein.")
        name = f"{which}_password"
        w = Wallet.load(self.dd.user_wallet if which == "wallet" else self.dd.node_key, self._pw(b, name))
        new = _str(b, "new_password")
        w.change_password(new)
        if self._dev[name] is not None:
            self._dev[name] = new
        return {"changed": which}

    # -- API key for external apps (see privchain/extapi.py) ----------------------------
    def extkey_status(self, b):
        cfg = self.dd.config()
        port = self._ext_srv.server_address[1] if self._ext_srv else cfg.get("ext_port", 8766)
        return {"exists": bool(cfg.get("ext_key_sha256")), "created": cfg.get("ext_key_created"), "port": port,
                "running": self._ext_srv is not None, "error": self._ext_error, "auto_blocks": self._auto_status()}

    def extkey_create(self, b):
        """New key, shown once; replaces (invalidates) any previous key. Only its SHA-256 is stored."""
        key = "pck_" + secrets.token_urlsafe(32)
        self.dd.update_config(ext_key_sha256=hashlib.sha256(key.encode()).hexdigest(),
                              ext_key_created=int(time.time()), ext_port=self.dd.config().get("ext_port", 8766))
        self.ext_sync()
        return {"key": key}

    def extkey_delete(self, b):
        self.dd.update_config(ext_key_sha256=None, ext_key_created=None)
        self.ext_sync()
        return self.extkey_status(b)

    def ext_sync(self):
        """Run the external-app server exactly while a key exists. A busy port is reported, never raised."""
        from .extapi import make_ext_server  # late import: extapi builds on this module
        cfg = self.dd.config()
        if cfg.get("ext_key_sha256") and self._ext_srv is None:
            try:
                self._ext_srv = make_ext_server(self, cfg.get("ext_port", 8766))
            except OSError as e:
                self._ext_error = f"Port {cfg.get('ext_port', 8766)} nicht verfügbar: {e.strerror or e}"
                return
            self._ext_error = None
            threading.Thread(target=self._ext_srv.serve_forever, daemon=True).start()
        elif not cfg.get("ext_key_sha256"):
            self.ext_stop()

    def ext_stop(self):
        srv, self._ext_srv, self._ext_error = self._ext_srv, None, None
        if srv:
            srv.shutdown()
            srv.server_close()

    # -- auto blocks ------------------------------------------------------------------
    def _auto_status(self):
        return {"enabled": bool(self.dd.config().get("auto_blocks")), **self._auto}

    def auto_block_step(self):
        """One run of the app's auto-block thread: a block only if enabled, this node is the creator, the
        node password is remembered (dev mode) and transactions are pending. Errors are recorded, not raised."""
        with self.lock:
            try:
                if not (self.dd.config().get("auto_blocks") and self.dd.initialized and self.dd.node_key.exists()
                        and self._dev["node_password"] is not None):
                    return None
                s = self._store()
                try:
                    if not s.mempool_count():
                        return None
                finally:
                    s.close()
                self._auto["last_run"] = int(time.time())
                r = self.block({})  # empty body -> remembered node password
                self._auto.update(last_block=r["height"], last_error=None)
                return r
            except Exception as e:  # noqa: BLE001 – shown in status, the thread must keep running
                self._auto["last_error"] = str(e) or type(e).__name__
                return None

    def init(self, b):
        genesis, words = node.initialize(self.dd, _str(b, "node_password"), _str(b, "wallet_password"))
        return {"genesis": genesis, "words": words}

    def add_tx(self, b):
        text = _str(b, "text")
        if not text.strip():  # the signed text itself stays as typed
            raise ValidationError("Feld 'text' ist leer.")
        payload = {"text": text}
        if b.get("passphrase"):
            if len(b["passphrase"]) < 8:
                raise WalletError("Die Passphrase braucht mindestens 8 Zeichen.")
            payload = txm.seal_text(_str(b, "passphrase"), text)
        txm._validate_data(payload)  # fail before touching the wallet
        wallet = Wallet.load(self.dd.user_wallet, self._pw(b, "wallet_password"))
        key = wallet.new_key("one-time")  # privacy default: fresh key per transaction
        s = self._store()
        try:
            chain = Blockchain(s)
            t = txm.create(key, "data", payload, chain=chain.chain_id)
            chain.submit(t)
        finally:
            s.close()
        return {"id": t["id"], "address": txm.address(key.public_hex)}

    def notarize(self, b):
        sha, again = _str(b, "sha256"), b.get("again", False)
        txm._validate_notary({"sha256": sha})  # fail before touching the wallet
        if not isinstance(again, bool):
            raise ValidationError("again muss true oder false sein.")
        s = self._store()
        try:
            found = [] if again else notary.lookup(s, self.dd.notary, sha)
            if found:  # checked before a key is derived; notary.notarize re-checks
                raise Conflict(f"Diese Datei ist bereits notarisiert (Transaktion {found[0][0]['id'][:16]}…).",
                               existing=[t["id"] for t, _ in found])
            key = Wallet.load(self.dd.user_wallet, self._pw(b, "wallet_password")).new_key("one-time")
            chain = Blockchain(s)
            t, salt = notary.notarize(chain, key, sha, self.dd.notary, again=again)
            proof = notary.proof_json(sha, salt, t["id"], chain.chain_id)
        finally:
            s.close()
        return {"id": t["id"], "salt": salt, "proof": proof}

    def anchor(self, b):
        h = _str(b, "sha256")
        self.anchors.path(h)  # validates the hash before any network access
        if self.anchors.get(h) is not None:
            raise anchor.AnchorError("already anchored – refresh the proof instead")
        data, accepted = anchor.stamp(h, calendar=anchor.calendar_for(self._ots_socks()))
        self.anchors.put(h, data)
        return {**anchor.info(data), "calendars_accepted": len(accepted)}

    def anchor_refresh(self, b):
        """Refresh one proof (sha256 given) now, or start "update all" in the background (one by one, with pauses)."""
        socks = self._ots_socks()  # network on but Tor not ready: error, never a silent direct connection
        if not b.get("sha256"):
            n = sum(not anchor.info(self.anchors.get(h))["complete"] for h in self.anchors.all())
            if not (self._ots_thread and self._ots_thread.is_alive()):  # one run at a time
                self._ots_thread = threading.Thread(target=anchor.refresh_all, args=(self.anchors, socks), daemon=True)
                self._ots_thread.start()
            return {"started": True, "count": n}
        h = _str(b, "sha256")
        data = self.anchors.get(h)
        if data is None:
            raise anchor.AnchorError("no proof for this file")
        if not anchor.info(data)["complete"]:
            data, changed = anchor.upgrade(data, anchor.calendar_for(socks))
            if changed:
                self.anchors.put(h, data)
        return {"anchors": [anchor.info(data)]}

    def _ots_socks(self):
        return self.network.ots_socks_port() if self.network is not None else None

    def anchor_verify(self, b):
        h = _str(b, "sha256")
        data = self.anchors.get(h)
        if data is None:
            raise anchor.AnchorError("no proof for this file")
        result = anchor.verify_bitcoin(data)
        self.anchors.put_verification(h, result)
        return result

    def export(self, b):
        """PDF report (+ .ots proof if anchored) into the user's proof folder."""
        h = _str(b, "sha256")
        self.anchors.path(h)  # validates the hash
        s = self._store()
        try:
            records = notary_records(s, self.dd, h, b.get("salt") or None)
            chain_valid = Blockchain(s).validation(self.dd.config().get("genesis_hash"))["ok"]
            genesis = Blockchain(s).chain_id
        finally:
            s.close()
        data, info = self.anchors.get(h), anchor_info(self.dd, h)
        if not records and data is None:
            raise anchor.AnchorError("file is neither notarized nor anchored")
        name = (b.get("name") or "").strip()
        # the original file name only ends up in the user's own folder and report; never sent anywhere
        stem = certs.safe_name(name, h[:16])
        self.export_dir.mkdir(parents=True, exist_ok=True)
        pdf = self.export_dir / f"{stem} - Nachweis.pdf"
        pdf.write_bytes(report.proof_report(name, h, records, info, info and info.get("verification"), chain_valid))
        paths = [str(pdf)]
        salted = next((r for r in records if r["salt"]), None)
        if salted:  # v2: third parties need file + salt; the JSON proof carries the salt
            proof = self.export_dir / f"{stem} - Nachweis.json"
            proof.write_text(json.dumps(notary.proof_json(h, salted["salt"], salted["tx_id"], genesis), indent=2),
                             encoding="utf-8")
            paths.append(str(proof))
        if data is not None:
            (self.export_dir / f"{stem}.ots").write_bytes(data)
            paths.append(str(self.export_dir / f"{stem}.ots"))
        return {"paths": paths, "folder": str(self.export_dir)}

    # -- tokens -------------------------------------------------------------------
    def _wallet_and_store(self, b):
        wallet = Wallet.load(self.dd.user_wallet, self._pw(b, "wallet_password"))
        return wallet, self._store()

    def token_create(self, b):
        wallet, s = self._wallet_and_store(b)
        try:
            t = tokens.create_token(Blockchain(s), wallet, _str(b, "symbol"), _str(b, "name"), b.get("supply"))
        finally:
            s.close()
        return {"id": t["id"], "symbol": t["payload"]["symbol"]}

    def token_send(self, b):
        wallet, s = self._wallet_and_store(b)
        try:
            return {"ids": tokens.send(Blockchain(s), wallet, _str(b, "symbol"), _str(b, "to"), b.get("amount"))}
        finally:
            s.close()

    def token_receive(self, b):
        return {"address": tokens.receive_address(Wallet.load(self.dd.user_wallet, self._pw(b, "wallet_password")))}

    def token_balances(self, b):
        wallet, s = self._wallet_and_store(b)
        try:
            return {"tokens": tokens.balances(s, wallet), "history": tokens.history(s, wallet)}
        finally:
            s.close()

    # -- network (called without self.lock) ------------------------------------------------
    def _net(self):
        if self.network is None:
            raise ValidationError("Das Netzwerk gibt es nur in der Desktop-App.")
        return self.network

    def net_status(self, b):
        return {**self._net().status(), "authority": self.dd.node_key.exists()}

    def net_enable(self, b):
        on = b.get("enabled")
        if not isinstance(on, bool):
            raise ValidationError("enabled muss true oder false sein.")
        pub = b.get("publish_onion")
        if pub is not None and not isinstance(pub, bool):
            raise ValidationError("publish_onion muss true oder false sein.")
        net = self._net()
        if pub is not None:
            self.dd.update_config(publish_onion=pub)
            net.stop()  # Tor is restarted below with or without the onion service
        self.dd.update_config(network_enabled=on)
        net.start() if on else net.stop()
        return self.net_status(b)

    def net_peer(self, b):
        net, peers = self._net(), list(self.dd.config().get("peers", []))
        if b.get("add"):
            host, port, _ = p2p.parse_peer(b["add"])
            addr = host if host.endswith(".onion") else f"{host}:{port}"
            if addr in (net.onion, net.status()["local_address"]):
                raise ValidationError("Das ist die eigene Adresse dieses Nodes.")
            if addr not in peers:
                if len(peers) >= 20:
                    raise ValidationError("Höchstens 20 Peers.")
                peers.append(addr)
        if b.get("remove"):
            peers = [p for p in peers if p != b["remove"]]
        self.dd.update_config(peers=peers)
        return self.net_status(b)

    def net_sync(self, b):
        self._net().wait_ready(5)
        self._net().sync_all()
        return self.net_status(b)

    def join(self, b):
        """Join an existing chain: replicate it from a peer and create a fresh wallet (then join_pending)."""
        return node.join(self.dd, self.lock, self._net(), _str(b, "peer"), _str(b, "wallet_password"))

    def join_confirm(self, b):
        if not self.dd.join_pending:
            raise Conflict("Es gibt keinen Beitritt zu bestätigen.")
        node.join_confirm(self.dd)
        return {"confirmed": True}

    def join_cancel(self, b):
        """Genesis did not match: set the just-joined chain aside (renamed, never deleted), network off."""
        if not self.dd.join_pending:
            raise Conflict("Nichts abzubrechen.")
        node.join_cancel(self.dd, self.lock, self._net())
        return {"cancelled": True}

    # -- certificates ---------------------------------------------------------------
    def cert_issue(self, b):
        wallet, s = self._wallet_and_store(b)
        try:
            f = certs.FIELDS
            details = b.get("details") or ""
            if not isinstance(details, str) or len(details.strip()) > f["details"]:
                raise ValidationError(f"Feld 'details' ist zu lang (höchstens {f['details']} Zeichen).")
            doc = certs.issue(Blockchain(s), wallet, self.dd.certs,
                              *(_text(b, k, f[k]) for k in ("issuer_name", "title", "holder")), details)
        finally:
            s.close()
        # the only time the full certificate (JSON + PDF) exists on this node: hand it over, then delete it (U5)
        paths = certs.export_issued(doc, self.export_dir)
        return {"tx": doc["tx"], "doc": doc, "paths": [str(p) for p in paths], "folder": str(self.export_dir)}

    def cert_delete_local(self, b):
        return certs.delete_local(self.dd.certs, self.export_dir, _str(b, "tx"))

    def cert_revoke(self, b):
        wallet, s = self._wallet_and_store(b)
        try:
            return {"id": certs.revoke(Blockchain(s), wallet, _str(b, "tx"))["id"]}
        finally:
            s.close()

    def cert_verify(self, b):
        s = self._store()
        try:
            return certs.verify(s, b.get("doc"))
        finally:
            s.close()

    def cert_issued(self, b):
        s = self._store()
        try:
            return {"certs": certs.issued_list(s, self.dd.certs)}
        finally:
            s.close()

    # -- recovery words ---------------------------------------------------------
    def words_show(self, b):
        return {"words": show_words(self.dd.user_wallet, self.dd.node_key, self._pw(b, "wallet_password"),
                                    lambda: self._pw(b, "node_password"))}

    def words_setup(self, b):
        w = Wallet.load(self.dd.user_wallet, self._pw(b, "wallet_password"))
        words = new_words()
        w.set_words(words)
        self.dd.update_config(recovery_words=True)
        return {"words": words}

    def words_recover(self, b):
        words = check_words(_str(b, "words"))  # fail fast, before scanning the chain
        s = self._store()
        try:
            result = node.recover(self.dd, s, words, _str(b, "wallet_password"), b.get("node_password") or "")
            self.dev_lock(b)  # recovery sets new passwords: remembered ones would be stale
            return result
        finally:
            s.close()

    def anchor_open(self, b):
        if self.open_folder is None:
            raise anchor.AnchorError("opening folders is only available in the desktop app")
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.open_folder(self.export_dir)  # fixed folder only – never a path from the request
        return {"folder": str(self.export_dir)}

    def block(self, b):
        if not self.dd.node_key.exists():
            raise ValidationError("Nur der Ersteller dieser Blockchain erzeugt Blöcke – deine Transaktionen gehen ins Netzwerk "
                                  "und werden dort aufgenommen.")
        authority = Wallet.load(self.dd.node_key, self._pw(b, "node_password")).first_key()
        s = self._store()
        try:
            blk = Blockchain(s).produce_block(authority)
        finally:
            s.close()
        return {"height": blk["header"]["height"], "hash": blk["hash"], "tx_count": blk["header"]["tx_count"]}

    def decrypt(self, b):
        s = self._store()
        try:
            found = s.get_tx(_str(b, "id"))
        finally:
            s.close()
        if not found or "sealed" not in found[0]["payload"]:
            raise ValidationError("Keine verschlüsselte Transaktion mit dieser ID.")
        return {"text": txm.open_text(_str(b, "passphrase"), found[0]["payload"])}

    def backup(self, b):
        s = self._store()
        try:
            return {"path": str(node.backup(self.dd, self.backup_root / node.backup_name(), s))}
        finally:
            s.close()

    def auto_backup(self):
        """Called hourly by the app; serialized with all other writes."""
        with self.lock:
            return self._auto_backup(force=False)

    def _auto_backup(self, force: bool):
        if not self.dd.initialized:
            return None
        s = self._store()
        try:
            return node.auto_backup(self.dd, s, force=force)
        finally:
            s.close()

    # -- restore (D2, D6) ---------------------------------------------------------------
    def _backup_src(self, b) -> Path:
        d = _str(b, "path").strip()
        if not Path(d).is_absolute() or not Path(d).is_dir():
            raise ValidationError(f"Backup-Ordner existiert nicht: {d}")
        if Path(d).resolve() == self.dd.root.resolve():
            raise ValidationError("Das ist der Datenordner selbst, kein Backup.")
        return Path(d)

    def restore_check(self, b):
        return backup.check(self._backup_src(b), self.dd)

    def restore(self, b):
        """Replace the data with a backup; the old data is renamed (…before-restore-<stamp>), never deleted."""
        src = self._backup_src(b)
        if b.get("confirm") is not True:
            raise ValidationError("Bitte die Wiederherstellung ausdrücklich bestätigen.")
        rep = backup.check(src, self.dd)
        if not rep["ok"]:
            raise ValidationError("Backup ungültig: " + "; ".join(rep["errors"]))
        if self.dd.initialized and not rep["same_chain"] and b.get("confirm_other_chain") is not True:
            raise Conflict("Das Backup gehört zu einer anderen Blockchain. Bitte das ausdrücklich ein zweites Mal "
                           "bestätigen.", check=rep)
        onion = b.get("restore_onion", rep["creator"])  # D2: backup.restore takes it only from a creator backup
        if not isinstance(onion, bool):
            raise ValidationError("restore_onion muss true oder false sein.")
        self.restoring = True  # caller holds self.lock: no write and no ext API call runs meanwhile
        try:
            if self.network is not None:
                self.network.stop()  # stays off afterwards (backup.restore sets network_enabled=False)
            self.ext_stop()
            out = backup.restore(self.dd, src, onion)
            if self.dd.initialized:
                SQLiteStorage(self.dd.db).close()  # read-write open applies schema migrations of an older backup
        finally:
            self.restoring = False
            self.ext_sync()
        self.dev_lock(b)  # remembered passwords belonged to the replaced wallets
        return out

    def backup_now(self, b):
        if not self.dd.config().get("auto_backup_dir"):
            raise ValidationError("Kein Backup-Ordner festgelegt.")
        path = self._auto_backup(force=True)  # handle() already holds the lock
        if path is None:
            raise ValidationError(self.dd.config().get("last_auto_backup_error") or "Backup fehlgeschlagen.")
        return {"path": path}

    def settings(self, b):
        if "auto_backup_dir" in b:
            d = b["auto_backup_dir"]
            if not isinstance(d, str):
                raise ValidationError("auto_backup_dir muss Text sein.")
            d = d.strip()
            if d and (not Path(d).is_absolute() or not Path(d).is_dir()):
                raise ValidationError(f"Ordner existiert nicht: {d}")
            if d and Path(d).resolve() in (self.dd.root.resolve(), *self.dd.root.resolve().parents):
                raise ValidationError("Der Backup-Ordner darf den Datenordner nicht enthalten.")
            self.dd.update_config(auto_backup_dir=d or None, last_auto_backup_error=None)
        if "update_check" in b:
            if not isinstance(b["update_check"], bool):
                raise ValidationError("update_check muss true oder false sein.")
            self.dd.update_config(update_check=b["update_check"])
        if "auto_blocks" in b:
            if not isinstance(b["auto_blocks"], bool):
                raise ValidationError("auto_blocks muss true oder false sein.")
            self.dd.update_config(auto_blocks=b["auto_blocks"])
        return {"version": __version__, "update_check": self.dd.config().get("update_check"),
                "recovery_words": bool(self.dd.config().get("recovery_words")),
                "updates_configured": bool(updater.UPDATE_PUBKEY), "data_dir": str(self.dd.root),
                "backup_dir": str(self.backup_root), "auto_backup_dir": self.dd.config().get("auto_backup_dir"),
                "last_auto_backup": self.dd.config().get("last_auto_backup"),
                "last_auto_backup_error": self.dd.config().get("last_auto_backup_error"),
                "auto_blocks": bool(self.dd.config().get("auto_blocks")), "auto_block_status": self._auto_status()}

    def update_check(self, b):
        self._pending_update = info = updater.check()
        return {k: info[k] for k in ("current", "latest", "available", "notes")}

    def update_install(self, b):
        if not self._pending_update or not self._pending_update.get("available"):
            raise updater.UpdateError("no update available – check first")
        if self.on_install is None:
            raise updater.UpdateError("self-update is only available in the installed app")
        path = updater.download_verified(self._pending_update)
        self.on_install(path)
        return {"installing": self._pending_update["latest"]}


def _str(body, name) -> str:
    v = body.get(name)
    if not isinstance(v, str) or not v:
        raise ValidationError(f"Feld {name!r} fehlt.")
    return v


def _text(body, name, limit: int) -> str:
    """Content field: whitespace-only counts as missing; limit in characters (as certs.FIELDS)."""
    v = body.get(name)
    if not isinstance(v, str) or not v.strip():
        raise ValidationError(f"Feld {name!r} fehlt.")
    if len(v.strip()) > limit:
        raise ValidationError(f"Feld {name!r} ist zu lang (höchstens {limit} Zeichen).")
    return v.strip()


def _int(query, name, default):
    try:
        return int(query.get(name, [default])[0])
    except (TypeError, ValueError):
        return default


def make_handler(api: Api, port: int, write: WriteApi | None = None, token: str | None = None):
    allowed_hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]")}

    class Handler(BaseHTTPRequestHandler):
        server_version = "privchain"
        sys_version = ""

        def log_message(self, *args):  # privacy: no access log
            pass

        def _send(self, status, body: bytes, ctype):
            self.send_response(status)
            self.send_header("Content-Type", ctype if ctype.startswith("image/") else f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, obj):
            self._send(status, json.dumps(obj).encode(), "application/json")

        def do_GET(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self._json(403, {"error": "Host nicht erlaubt."})
            url = urlparse(self.path)
            if url.path in STATIC:
                name, ctype = STATIC[url.path]
                return self._send(200, files("privchain").joinpath("static", name).read_bytes(), ctype)
            if url.path.startswith("/api/"):
                try:
                    status, obj = api.handle(url.path, parse_qs(url.query))
                except Exception as e:  # never leak a traceback to the client
                    status, obj = 500, {"error": type(e).__name__}
                return self._json(status, obj)
            return self._json(404, {"error": "Nicht gefunden."})

        def do_POST(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self._json(403, {"error": "Host nicht erlaubt."})
            if write is None or not token:
                return self._json(405, {"error": "Explorer ist schreibgeschützt."})
            if not hmac.compare_digest(self.headers.get("X-PrivChain-Token", ""), token):
                return self._json(403, {"error": "Ungültiges Sitzungs-Token."})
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
            try:
                status, obj = write.handle(urlparse(self.path).path, body)
            except Exception as e:  # never leak a traceback
                status, obj = 500, {"error": type(e).__name__}
            self._json(status, obj)

        def _deny(self):
            self._json(405, {"error": "Methode nicht erlaubt."})

        do_PUT = do_DELETE = do_PATCH = _deny

    return Handler


class LocalServer(ThreadingHTTPServer):
    # on Windows SO_REUSEADDR lets a second socket bind a port that is in use (port sharing/hijack)
    allow_reuse_address = os.name != "nt"


def make_server(data_dir: DataDir, host: str = "127.0.0.1", port: int = 8765,
                write: WriteApi | None = None, token: str | None = None) -> ThreadingHTTPServer:
    if host not in LOOPBACK:
        raise ValueError("Der Explorer bindet nur an Loopback-Adressen.")
    if write is not None and (not token or len(token) < 32):
        raise ValueError("Schreibzugriff braucht ein starkes Sitzungs-Token.")
    srv = LocalServer((host, port), None)
    srv.RequestHandlerClass = make_handler(Api(data_dir, write.network if write else None, write),
                                           srv.server_address[1], write, token)
    return srv
