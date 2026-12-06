"""Optional Bitcoin anchoring of notarized file hashes via OpenTimestamps (opentimestamps.org).

Uses the reference library `opentimestamps` (python-opentimestamps). Nothing is contacted unless the
user explicitly asks to anchor or to refresh a proof.

Privacy: like the reference client (`ots stamp`) we append a random 128-bit nonce to the file
hash and hash again before submitting. Calendars therefore never see the file hash itself and
cannot test whether you anchored a known file. Calendars do see your IP address.

Result: a standard detached `.ots` proof. Together with the original file anyone can verify it
independently (e.g. on opentimestamps.org) without trusting PrivChain or you.
Verification (`verify_bitcoin`, on explicit request only): the Bitcoin block header is fetched
from two independent explorers, which must return the identical header; its hash must match,
it must carry real proof-of-work above a high floor, and its Merkle root must equal the value
the proof computes. The explorers see the IP address and the block height asked for.

"Update all" (`refresh_all`) asks for one proof at a time with a random OTS_DELAY in between, so a calendar
cannot link a user's proofs by timing. With the P2P network on, calendars are reached only over Tor
(`TorCalendar`, own circuit per request) - never silently direct. With the network off: direct, as before.
"""
import hashlib
import http.client
import json
import os
import secrets
import ssl
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from opentimestamps.calendar import RemoteCalendar, _read_timestamp  # shortcut: private helper, pinned lib
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

# Independent public calendars (same defaults as the reference client).
CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
)
TIMEOUT = 15
USER_AGENT = "privchain"
EXPLORERS = ("https://blockstream.info/api", "https://mempool.space/api")
# Every block with an OpenTimestamps attestation (2016+) has a target far below 2^188, so a forged
# header that passes would need >= 2^68 hashes of work - on top of fooling both explorers over TLS.
MAX_TARGET = 2 ** 188
OTS_DELAY = (10, 60)  # seconds, uniform, between two proofs in "update all"


class AnchorError(Exception):
    pass


def _calendar(url: str) -> RemoteCalendar:
    return RemoteCalendar(url, user_agent=USER_AGENT)


class TorCalendar:
    """Same interface as RemoteCalendar, but each request goes over Tor on its own circuit (fresh SOCKS auth)."""

    def __init__(self, url: str, socks_port: int):
        u = urlparse(url)
        if u.scheme != "https" or not u.hostname:
            raise AnchorError("URL ohne HTTPS abgelehnt.")
        self.host, self.base, self.socks_port = u.hostname, u.path.rstrip("/"), socks_port

    def _request(self, method: str, path: str, msg: bytes, body: bytes | None, timeout) -> Timestamp:
        from .p2p import socks5_connect  # late: p2p pulls in the chain modules
        sock = socks5_connect(self.socks_port, self.host, 443, timeout=timeout or TIMEOUT,
                              isolation=secrets.token_hex(8))
        conn = http.client.HTTPConnection(self.host, 443, timeout=timeout or TIMEOUT)
        try:
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=self.host)
            conn.request(method, self.base + path, body=body,
                         headers={"Accept": "application/vnd.opentimestamps.v1", "User-Agent": USER_AGENT})
            r = conn.getresponse()
            if r.status == 404:
                raise KeyError("not found")
            if r.status != 200:
                raise AnchorError(f"Kalender antwortet mit {r.status}.")
            return _read_timestamp(r, msg)
        finally:
            conn.close()
            sock.close()

    def submit(self, digest: bytes, timeout=None) -> Timestamp:
        return self._request("POST", "/digest", digest, digest, timeout)

    def get_timestamp(self, commitment: bytes, timeout=None) -> Timestamp:
        return self._request("GET", "/timestamp/" + commitment.hex(), commitment, None, timeout)


def calendar_for(socks_port: int | None):
    """Calendar factory for stamp()/upgrade(): over Tor when a SOCKS port is given, else direct (None)."""
    return (lambda url: TorCalendar(url, socks_port)) if socks_port else None


def _serialize(f: DetachedTimestampFile) -> bytes:
    ctx = BytesSerializationContext()
    f.serialize(ctx)
    return ctx.getbytes()


def _load(data: bytes) -> DetachedTimestampFile:
    try:
        return DetachedTimestampFile.deserialize(BytesDeserializationContext(data))
    except Exception as e:  # library raises several types for malformed input
        raise AnchorError(f"Ungültiger .ots-Nachweis: {e}") from None


def stamp(file_sha256: str, calendars=CALENDARS, calendar=None) -> tuple[bytes, list[str]]:
    """Submit a (blinded) file hash to the calendars. Returns (.ots bytes, calendars that accepted)."""
    calendar = calendar or _calendar
    f = DetachedTimestampFile(OpSHA256(), Timestamp(bytes.fromhex(file_sha256)))
    tip = f.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())
    ok, errors = [], []
    for url in calendars:
        try:
            tip.merge(calendar(url).submit(tip.msg, timeout=TIMEOUT))
            ok.append(url)
        except Exception as e:
            errors.append(f"{url}: {type(e).__name__}")
    if not ok:
        raise AnchorError("Kein Kalender erreichbar (" + "; ".join(errors) + ")")
    return _serialize(f), ok


def _pending(ts: Timestamp):
    """Yield (sub_timestamp, calendar_uri) for every pending attestation."""
    for att in list(ts.attestations):
        if isinstance(att, PendingAttestation):
            yield ts, att.uri
    for sub in list(ts.ops.values()):
        yield from _pending(sub)


def upgrade(data: bytes, calendar=None) -> tuple[bytes, bool]:
    """Ask the calendars for the finished Bitcoin proof. Returns (.ots bytes, changed)."""
    calendar = calendar or _calendar
    f = _load(data)
    if info(data)["complete"]:
        return data, False
    changed = False
    for sub, uri in list(_pending(f.timestamp)):
        if uri not in CALENDARS:  # never contact a URL that came out of a proof file
            continue
        try:
            sub.merge(calendar(uri).get_timestamp(sub.msg, timeout=TIMEOUT))
            changed = True
        except Exception:  # not ready yet (404) or offline: keep the pending attestation
            pass
    return (_serialize(f), True) if changed and _serialize(f) != data else (data, False)


def info(data: bytes) -> dict:
    f = _load(data)
    atts = [a for _, a in f.timestamp.all_attestations()]
    heights = sorted({a.height for a in atts if isinstance(a, BitcoinBlockHeaderAttestation)})
    return {"file_sha256": f.file_digest.hex(), "complete": bool(heights), "bitcoin_heights": heights,
            "pending_calendars": sorted({a.uri for a in atts if isinstance(a, PendingAttestation)})}


def _https_get(url: str) -> str:
    if not url.startswith("https://"):
        raise AnchorError("URL ohne HTTPS abgelehnt.")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=ssl.create_default_context()) as r:
        return r.read(4096).decode("ascii", "replace").strip()


def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def check_header(header: bytes, block_hash: str) -> None:
    """Raises AnchorError unless `header` is an 80-byte Bitcoin header with this hash and real proof-of-work."""
    if len(header) != 80:
        raise AnchorError("Block-Header hat die falsche Länge.")
    h = _sha256d(header)
    if h[::-1].hex() != block_hash:
        raise AnchorError("Block-Header passt nicht zu seinem Hash.")
    bits = int.from_bytes(header[72:76], "little")
    target = (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))
    if not 0 < target <= MAX_TARGET or int.from_bytes(h, "little") > target:
        raise AnchorError("Block-Header ohne gültigen Proof-of-Work.")


def block_header(height: int, explorers=EXPLORERS, get=None) -> tuple[bytes, list[str]]:
    """The header at `height`; every explorer must answer and all must agree."""
    get = get or _https_get
    headers = []
    for base in explorers:
        try:
            block_hash = get(f"{base}/block-height/{height}")
            header = bytes.fromhex(get(f"{base}/block/{block_hash}/header"))
        except (OSError, ValueError) as e:
            raise AnchorError(f"{base.split('/')[2]} not reachable ({type(e).__name__})") from None
        check_header(header, block_hash)
        headers.append(header)
    if len(set(headers)) != 1:
        raise AnchorError("Die Explorer melden unterschiedliche Daten zu diesem Bitcoin-Block.")
    return headers[0], [b.split("/")[2] for b in explorers]


def verify_bitcoin(data: bytes, get=None) -> dict:
    """Check the proof against real Bitcoin block headers. Network access - call only on user request."""
    for msg, att in _load(data).timestamp.all_attestations():
        if isinstance(att, BitcoinBlockHeaderAttestation):
            header, sources = block_header(att.height, get=get)
            if header[36:68] != msg:  # Merkle root, internal byte order
                raise AnchorError(f"Nachweis passt NICHT zu Bitcoin-Block {att.height}.")
            return {"verified": True, "height": att.height, "time": int.from_bytes(header[68:72], "little"),
                    "sources": sources}
    raise AnchorError("Nachweis hat noch keine Bitcoin-Bestätigung.")


def refresh_all(store: "AnchorStore", socks_port: int | None = None, delay: float | None = None,
                stop: threading.Event | None = None) -> list[dict]:
    """"Update all": pending proofs one by one, a random OTS_DELAY (or `delay`) between two requests,
    over Tor when `socks_port` is given. Returns info() of every proof (stops early when `stop` is set)."""
    stop, calendar, asked, result = stop or threading.Event(), calendar_for(socks_port), False, []
    for h in store.all():
        data = store.get(h)
        if not info(data)["complete"]:
            if asked and stop.wait(random_delay(OTS_DELAY) if delay is None else delay):
                break
            asked = True
            data, changed = upgrade(data, calendar)
            if changed:
                store.put(h, data)
        result.append(info(data))
    return result


def random_delay(bounds: tuple[int, int]) -> float:
    lo, hi = bounds
    return lo + secrets.randbelow((hi - lo) * 1000 + 1) / 1000


def _retry_locked(fn):
    """Windows: a proof being replaced in the background is briefly locked for readers and writers. Retry for ~1 s."""
    for i in range(20):
        try:
            return fn()
        except PermissionError:
            if i == 19:
                raise
            time.sleep(0.05)


class AnchorStore:
    """One .ots proof per file hash in <data>/ots/. Writes are atomic."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def path(self, file_sha256: str) -> Path:
        if len(file_sha256) != 64 or any(c not in "0123456789abcdef" for c in file_sha256):
            raise AnchorError("sha256 ungültig.")
        return self.root / f"{file_sha256}.ots"

    def get(self, file_sha256: str) -> bytes | None:
        p = self.path(file_sha256)
        return _retry_locked(p.read_bytes) if p.exists() else None

    def put(self, file_sha256: str, data: bytes) -> None:
        if info(data)["file_sha256"] != file_sha256:
            raise AnchorError("Nachweis gehört nicht zu dieser Datei.")
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.path(file_sha256).with_suffix(".tmp")
        tmp.write_bytes(data)
        _retry_locked(lambda: os.replace(tmp, self.path(file_sha256)))

    def all(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("*.ots")) if self.root.exists() else []

    def get_verification(self, file_sha256: str) -> dict | None:
        p = self.path(file_sha256).with_suffix(".json")
        return json.loads(_retry_locked(p.read_text)) if p.exists() else None

    def put_verification(self, file_sha256: str, result: dict) -> None:
        self.path(file_sha256).with_suffix(".json").write_text(json.dumps(result))
