"""Opt-in, signature-verified self-update via GitHub Releases.

Privacy: nothing is contacted unless the user enabled update checks (or clicks "check now").
The only request goes to api.github.com / GitHub's download host; no data is sent besides
what any HTTPS request reveals (IP address, User-Agent "privchain-updater").

Security: a release asset is only installed if its Ed25519 signature verifies against
UPDATE_PUBKEY, which is compiled into the app. The signed message binds version and file
hash, and only strictly newer versions are accepted (no downgrade/replay).
Protects against: tampered downloads, a compromised network/CDN, swapped release assets.
Does NOT protect against: takeover of the GitHub account that holds the signing secret
(it could change the workflow and sign anything) -> use 2FA on that account.
"""
import hashlib
import json
import re
import ssl
import tempfile
import urllib.request
from pathlib import Path

from . import __version__, crypto

REPO = "Hamzo069/privchain"
# Public half of the release-signing key (private half lives only in the GitHub Actions secret,
# used solely by the sign-and-publish job). Empty = updates disabled.
UPDATE_PUBKEY = "1b586fa85490ff102a1707cb5ceeade5911746053d041c3f927e10fee0b36909"
ASSET_RE = re.compile(r"^PrivChain-Setup-(\d+\.\d+\.\d+)\.exe$")
MAX_DOWNLOAD = 200 * 1024 * 1024
UA = {"User-Agent": "privchain-updater", "Accept": "application/vnd.github+json"}


class UpdateError(Exception):
    pass


def parse_version(v: str) -> tuple:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", v.strip())
    if not m:
        raise UpdateError(f"Ungültige Version {v!r}")
    return tuple(int(x) for x in m.groups())


def signed_message(version: str, file_sha256: bytes) -> bytes:
    return b"privchain-update/v1\n" + version.encode() + b"\n" + file_sha256


def sign_release(key: crypto.SigningKey, version: str, data: bytes) -> str:
    return key.sign(signed_message(version, hashlib.sha256(data).digest()))


def verify_release(version: str, data: bytes, sig_hex: str, pubkey: str | None = None) -> bool:
    pub = pubkey if pubkey is not None else UPDATE_PUBKEY
    return bool(pub) and crypto.verify(pub, sig_hex.strip(), signed_message(version, hashlib.sha256(data).digest()))


def _get(url: str, limit: int) -> bytes:
    if not url.startswith("https://"):
        raise UpdateError("URL ohne HTTPS abgelehnt.")
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=30, context=ssl.create_default_context()) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise UpdateError("Download zu groß.")
    return data


def check(current: str = __version__) -> dict:
    """Ask GitHub for the latest release. Returns {"available": bool, ...}."""
    if not UPDATE_PUBKEY:
        raise UpdateError("Updates sind in diesem Build nicht eingerichtet.")
    rel = json.loads(_get(f"https://api.github.com/repos/{REPO}/releases/latest", 1 << 20))
    latest = rel.get("tag_name", "")
    info = {"current": current, "latest": latest.lstrip("v"), "available": False,
            "notes": (rel.get("body") or "")[:4000]}
    if parse_version(latest) <= parse_version(current):
        return info
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    exe = next((n for n in assets if ASSET_RE.match(n) and ASSET_RE.match(n).group(1) == latest.lstrip("v")), None)
    if not exe or exe + ".sig" not in assets:
        raise UpdateError("Das Release hat keinen signierten Installer.")
    info.update(available=True, installer_url=assets[exe], signature_url=assets[exe + ".sig"], filename=exe)
    return info


def download_verified(info: dict, current: str = __version__) -> Path:
    """Download the installer and verify its signature. Returns the local path."""
    version = info["latest"]
    if parse_version(version) <= parse_version(current):
        raise UpdateError("Keine neuere Version.")
    sig = _get(info["signature_url"], 1024).decode("ascii", "replace")
    data = _get(info["installer_url"], MAX_DOWNLOAD)
    if not verify_release(version, data, sig):
        raise UpdateError("Signatur ungültig – Update abgelehnt.")
    path = Path(tempfile.mkdtemp(prefix="privchain-update-")) / info["filename"]
    path.write_bytes(data)
    return path
