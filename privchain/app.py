"""Desktop app: local server + native window (Edge WebView2 on Windows via pywebview).

Data lives outside the install directory so updates never touch it:
  Windows:  %LOCALAPPDATA%\\PrivChain\\data   (backups in ...\\PrivChain\\backups)
  other:    ~/.local/share/privchain/data
"""
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

from .chain import Blockchain
from .explorer import WriteApi, make_server
from .network import Network
from .node import DataDir
from .storage import SQLiteStorage, integrity_cached


def app_home() -> Path:
    if os.environ.get("PRIVCHAIN_HOME"):
        return Path(os.environ["PRIVCHAIN_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "PrivChain"
    return Path.home() / ".local" / "share" / "privchain"


def export_dir() -> Path:
    """User-visible folder for proof files (.ots), e.g. Documents\\PrivChain Nachweise."""
    docs = Path.home() / "Documents"
    return (docs if docs.exists() else Path.home()) / "PrivChain Nachweise"


def open_folder(path: Path) -> None:
    if sys.platform == "win32":
        os.startfile(path)  # noqa: S606 – fixed app folder, not user input
    else:
        subprocess.Popen(["xdg-open", str(path)])


def run_installer_and_exit(path: Path, before_exit=lambda: None) -> None:
    """Start the verified installer detached, then quit so it can replace our files."""
    if sys.platform != "win32":
        raise OSError("Automatische Installation gibt es nur unter Windows.")
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([str(path), "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/RESTARTAPPLICATIONS"],
                     creationflags=flags, close_fds=True)
    def stop_and_exit():
        try:
            before_exit()  # stop Tor so the installer can replace tor.exe
        finally:
            os._exit(0)

    threading.Timer(1.0, stop_and_exit).start()  # let the HTTP response reach the window first


def _backup_loop(write: WriteApi) -> None:
    while True:
        try:
            write.auto_backup()  # does nothing unless a folder is set and the last backup is > 24 h old
        except Exception:  # never let a backup problem stop the app; the error is shown in settings
            pass
        time.sleep(3600)


def _auto_block_loop(write: WriteApi, stop: threading.Event) -> None:
    while not stop.wait(60):
        write.auto_block_step()  # never raises; the last error is shown in settings


def full_check(dd: DataDir) -> None:
    """One full validation + integrity check at start (D4); read requests then use the cached result."""
    try:
        s = SQLiteStorage(dd.db, readonly=True)
        try:
            Blockchain(s).validate_chain(dd.config().get("genesis_hash"))
            integrity_cached(s)
        finally:
            s.close()
    except Exception:  # noqa: BLE001 – the dashboard runs the check again and shows the error
        pass


def main() -> int:
    home = app_home()
    dd = DataDir(home / "data")
    dd.root.mkdir(parents=True, exist_ok=True)
    if dd.initialized:
        SQLiteStorage(dd.db).close()  # opening read-write applies pending schema migrations after an update
        threading.Thread(target=full_check, args=(dd,), daemon=True).start()
    token = secrets.token_urlsafe(32)
    write = WriteApi(dd, home / "backups", on_install=lambda p: run_installer_and_exit(p, write.network.stop),
                     export_dir=export_dir(), open_folder=open_folder)
    write.network = Network(dd, write.lock)
    if dd.config().get("network_enabled"):
        write.network.start()
    srv = make_server(dd, port=0, write=write, token=token)  # port 0: free random port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=_backup_loop, args=(write,), daemon=True).start()
    stop = threading.Event()
    threading.Thread(target=_auto_block_loop, args=(write, stop), daemon=True).start()
    write.ext_sync()  # external-app API only while a key exists; a busy port is shown in its status
    url = f"http://127.0.0.1:{srv.server_address[1]}/?app={token}"
    try:
        import webview  # pywebview
    except ImportError:
        print(f"pywebview fehlt – die App öffnet sich im Browser.\n{url}")
        webbrowser.open(url)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass
    else:
        webview.create_window("PrivChain", url, width=1200, height=850, min_size=(420, 500))
        webview.start(private_mode=True)  # no persistent browser profile / cookies
    stop.set()
    with write.lock:  # let a running write finish
        write.ext_stop()
    write.network.stop()
    srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
