"""Runs a private Tor process: a SOCKS port for outgoing peer connections and an onion service for this node.

The Tor binary ships with the Windows installer (verified against the Tor Project's PGP signature at build time);
elsewhere the system `tor` is used. Tor keeps its keys in <data>/tor; the onion address stays the same as long
as that folder exists.
"""
import os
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


class Tor:
    def __init__(self, workdir: Path, target_port: int):
        self.workdir, self.target_port = Path(workdir), target_port
        self.proc, self.socks_port, self.onion = None, None, None
        self.log: list[str] = []

    def start(self, timeout: float = 180) -> tuple[str, int]:
        exe = tor_binary()
        if not exe:
            raise TorError("Tor nicht gefunden.")
        hs, data = self.workdir / "hs", self.workdir / "data"
        for d in (hs, data):  # Tor refuses group/world-readable key folders
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        self.socks_port = free_port()
        torrc = self.workdir / "torrc"
        torrc.write_text("\n".join([
            f"SocksPort 127.0.0.1:{self.socks_port}",
            f'DataDirectory "{data.as_posix()}"',
            f'HiddenServiceDir "{hs.as_posix()}"',
            f"HiddenServicePort {ONION_PORT} 127.0.0.1:{self.target_port}",
            "AvoidDiskWrites 1",
            "Log notice stdout",
        ]) + "\n", encoding="utf-8")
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
