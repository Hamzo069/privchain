"""Runs a private Tor process: a SOCKS port for outgoing peer connections and an onion service for this node.

The Tor binary ships with the Windows installer (verified against the Tor Project's PGP signature at build time);
elsewhere the system `tor` is used. Tor keeps its keys in <data>/tor; the onion address stays the same as long
as that folder exists. Only a publishing node (publish=True) runs an onion service; it exports Tor circuit ids
(PROXY lines) so the P2P server can limit spam per circuit.
"""
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .p2p import ONION_PORT


class TorError(Exception):
    pass


def tor_binary() -> str | None:
    if os.environ.get("PRIVCHAIN_TOR"):
        return os.environ["PRIVCHAIN_TOR"]
    if getattr(sys, "frozen", False):
        bundled = Path(sys.executable).parent / "tor" / ("tor.exe" if sys.platform == "win32" else "tor")
        if bundled.exists():
            return str(bundled)
    return shutil.which("tor")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tor_version(exe: str) -> tuple[int, ...] | None:
    """`tor --version` -> e.g. (0, 4, 8, 10); None if it cannot be read."""
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30,
                             creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"Tor version (\d+)\.(\d+)\.(\d+)", out)
    return tuple(map(int, m.groups())) if m else None


class Tor:
    def __init__(self, workdir: Path, target_port: int, publish: bool = True):
        self.workdir, self.target_port, self.publish = Path(workdir), target_port, publish
        self.proc, self.socks_port, self.onion = None, None, None
        self.log: list[str] = []

    def torrc(self, circuit_ids: bool) -> str:
        hs, data = self.workdir / "hs", self.workdir / "data"
        lines = [f"SocksPort 127.0.0.1:{self.socks_port}", f'DataDirectory "{data.as_posix()}"']
        if self.publish:
            lines += [f'HiddenServiceDir "{hs.as_posix()}"', f"HiddenServicePort {ONION_PORT} 127.0.0.1:{self.target_port}",
                      "HiddenServiceMaxStreams 32", "HiddenServiceMaxStreamsCloseCircuit 1"]
            if circuit_ids:  # Tor < 0.4.1 refuses to start with this option; then only the global spam limit applies
                lines.append("HiddenServiceExportCircuitID haproxy")
        return "\n".join(lines + ["AvoidDiskWrites 1", "Log notice stdout"]) + "\n"

    def start(self, timeout: float = 180) -> tuple[str | None, int]:
        """-> (onion address or None when not publishing, SOCKS port)."""
        exe = tor_binary()
        if not exe:
            raise TorError("Tor nicht gefunden.")
        hs, data = self.workdir / "hs", self.workdir / "data"
        for d in (hs, data) if self.publish else (data,):  # Tor refuses group/world-readable key folders
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        self.socks_port = free_port()
        torrc = self.workdir / "torrc"
        torrc.write_text(self.torrc(self.publish and (tor_version(exe) or ()) >= (0, 4, 1)), encoding="utf-8")
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        # local reference: stop() from another thread sets self.proc to None while we are still waiting
        proc = self.proc = subprocess.Popen([exe, "-f", str(torrc)], stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                            errors="replace", creationflags=flags)
        ready = threading.Event()

        def read():
            for line in proc.stdout:
                self.log = (self.log + [line.strip()])[-20:]
                if "Bootstrapped 100%" in line:
                    ready.set()

        threading.Thread(target=read, daemon=True).start()
        deadline = time.time() + timeout
        while not ready.wait(0.5):
            if proc.poll() is not None or time.time() > deadline:
                last = self.log[-1] if self.log else "keine Ausgabe"
                self.stop()
                raise TorError(f"Tor konnte keine Verbindung aufbauen: {last}")
        if not self.publish:
            return None, self.socks_port
        hostname = hs / "hostname"
        while not hostname.exists() and time.time() < deadline:
            time.sleep(0.2)
        if not hostname.exists():
            self.stop()
            raise TorError("Tor hat die Onion-Adresse nicht erstellt.")
        self.onion = hostname.read_text().strip()
        return self.onion, self.socks_port

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.proc and self.proc.stdout:
            self.proc.stdout.close()
        self.proc = None
