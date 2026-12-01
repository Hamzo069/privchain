"""Optional Bitcoin anchoring of notarized file hashes via OpenTimestamps (opentimestamps.org).

Uses the reference library `opentimestamps` (python-opentimestamps). Nothing is contacted unless the
user explicitly asks to anchor or to refresh a proof.

Privacy: like the reference client (`ots stamp`) we append a random 128-bit nonce to the file
hash and hash again before submitting. Calendars therefore never see the file hash itself and
cannot test whether you anchored a known file. Calendars do see your IP address.

Result: a standard detached `.ots` proof. Together with the original file anyone can verify it
independently (e.g. on opentimestamps.org) without trusting PrivChain or you.
Limit: this module does not check Bitcoin block headers itself; "complete" means a calendar
delivered a Bitcoin attestation. Independent verification is done with the .ots file.
"""
import os
from pathlib import Path

from opentimestamps.calendar import RemoteCalendar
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


class AnchorError(Exception):
    pass


def _calendar(url: str) -> RemoteCalendar:
    return RemoteCalendar(url, user_agent=USER_AGENT)


def _serialize(f: DetachedTimestampFile) -> bytes:
    ctx = BytesSerializationContext()
    f.serialize(ctx)
    return ctx.getbytes()


def _load(data: bytes) -> DetachedTimestampFile:
    try:
        return DetachedTimestampFile.deserialize(BytesDeserializationContext(data))
    except Exception as e:  # library raises several types for malformed input
        raise AnchorError(f"invalid .ots proof: {e}") from None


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
        raise AnchorError("no calendar reachable (" + "; ".join(errors) + ")")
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


class AnchorStore:
    """One .ots proof per file hash in <data>/ots/. Writes are atomic."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def path(self, file_sha256: str) -> Path:
        if len(file_sha256) != 64 or any(c not in "0123456789abcdef" for c in file_sha256):
            raise AnchorError("invalid sha256")
        return self.root / f"{file_sha256}.ots"

    def get(self, file_sha256: str) -> bytes | None:
        p = self.path(file_sha256)
        return p.read_bytes() if p.exists() else None

    def put(self, file_sha256: str, data: bytes) -> None:
        if info(data)["file_sha256"] != file_sha256:
            raise AnchorError("proof does not belong to this file")
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.path(file_sha256).with_suffix(".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, self.path(file_sha256))

    def all(self) -> list[str]:
        return sorted(p.stem for p in self.root.glob("*.ots")) if self.root.exists() else []
