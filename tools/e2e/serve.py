"""E2E launcher: the real app-mode server (WriteApi + make_server, as app.py wires it) on a throwaway data folder.

    python tools/e2e/serve.py <home-dir>

Prints one line "URL http://127.0.0.1:<port>/?app=<token>" once it serves. No Tor, no window, no update check:
the network object uses loopback only and stays off; the chain is created by the browser (setup page).
"""
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from privchain.explorer import WriteApi, make_server  # noqa: E402
from privchain.network import Network  # noqa: E402
from privchain.node import DataDir  # noqa: E402


def main() -> None:
    home = Path(sys.argv[1])
    dd = DataDir(home / "data")
    dd.root.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    write = WriteApi(dd, home / "backups", export_dir=home / "Nachweise", open_folder=lambda p: None)
    write.network = Network(dd, write.lock, use_tor=False)
    srv = make_server(dd, port=0, write=write, token=token)
    print(f"URL http://127.0.0.1:{srv.server_address[1]}/?app={token}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
