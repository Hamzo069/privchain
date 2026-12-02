"""Command line interface:  python -m privchain <command>  (or `privchain <command>`)."""
import argparse
import getpass
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from . import tx as txm
from .chain import Blockchain, ValidationError
from .crypto import CryptoError
from . import node
from .node import DataDir
from .anchor import AnchorError
from .storage import SQLiteStorage, StorageError, replace_database
from .wallet import Wallet, WalletError

ENV_NODE_PW = "PRIVCHAIN_NODE_PASSWORD"
ENV_WALLET_PW = "PRIVCHAIN_WALLET_PASSWORD"


class CliError(Exception):
    pass


def ask_password(prompt: str, env: str, confirm: bool = False) -> str:
    # Env vars are a convenience for scripts; they can be read by other processes of the same user.
    if os.environ.get(env):
        return os.environ[env]
    pw = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat: ") != pw:
        raise CliError("passwords do not match")
    return pw


def fmt_time(ts: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


_OPEN: list[SQLiteStorage] = []  # closed in main(); open handles lock files on Windows


def open_chain(dd: DataDir) -> Blockchain:
    if not dd.db.exists():
        raise CliError(f"no chain in {dd.root} – run `privchain init` first")
    _OPEN.append(SQLiteStorage(dd.db))
    return Blockchain(_OPEN[-1])


# -- commands ----------------------------------------------------------------
def cmd_init(dd: DataDir, a):
    if dd.db.exists() or dd.node_key.exists():
        raise CliError(f"{dd.root} already contains a chain")
    print("Node key password (protects the block-signing authority key):")
    node_pw = ask_password("  password: ", ENV_NODE_PW, confirm=True)
    print("Wallet password (protects your transaction keys, may differ):")
    wallet_pw = ask_password("  password: ", ENV_WALLET_PW, confirm=True)
    genesis, words = node.initialize(dd, node_pw, wallet_pw)
    print(f"Chain initialized in {dd.root.resolve()}\n  genesis: {genesis}")
    print("\nRECOVERY WORDS – write them down on paper, keep them offline, never share them:\n")
    for n, w in enumerate(words.split(), 1):
        print(f"  {n:2}. {w}")
    print("\nWith these words your keys can be restored if wallet files or passwords are lost.")


def cmd_status(dd: DataDir, a):
    chain = open_chain(dd)
    s = chain.store
    tip = s.get_block(s.height())
    print(f"height        {s.height()}  ({s.height() + 1} blocks)")
    print(f"transactions  {s.tx_count()} confirmed, {s.mempool_count()} pending")
    print(f"genesis       {chain.genesis['hash']}")
    print(f"latest        {tip['hash']}  {fmt_time(tip['header']['timestamp'])}")
    print(f"database      {dd.db}  schema v{s.schema_version()}  {s.size_bytes()} bytes")
    print("network       local-only (P2P not implemented in v1)")


def cmd_tx_add(dd: DataDir, a):
    chain = open_chain(dd)
    text = Path(a.file).read_text(encoding="utf-8") if a.file else a.text
    if not text:
        raise CliError("provide --text or --file")
    payload = {"text": text}
    if a.encrypt:
        passphrase = getpass.getpass("Passphrase for the payload (share it only with intended readers): ")
        if len(passphrase) < 8:
            raise CliError("passphrase must have at least 8 characters")
        payload = txm.seal_text(passphrase, text)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet password: ", ENV_WALLET_PW))
    # Privacy default: a fresh one-time key per transaction, so transactions are not linkable by sender.
    key = wallet.key_for(a.from_address) if a.from_address else wallet.new_key("one-time")
    t = txm.create(key, "data", payload)
    chain.submit(t)
    print(f"transaction {t['id']} added to mempool\n  sender address {txm.address(key.public_hex)}")
    print("run `privchain block create` to include it in a block")


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_notarize(dd: DataDir, a):
    chain = open_chain(dd)
    digest = file_sha256(a.file)
    if chain.store.find_digest(digest) and not a.again:
        raise CliError("this file is already notarized – see `privchain verify`, or use --again")
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet password: ", ENV_WALLET_PW))
    t = txm.create(wallet.new_key("one-time"), "notary", {"sha256": digest})
    chain.submit(t)
    print(f"SHA-256 {digest}\nnotarization {t['id']} added to mempool – run `privchain block create`")
    print("(only the hash is stored – not the file, its name or its size)")


def cmd_verify(dd: DataDir, a):
    chain = open_chain(dd)
    digest = file_sha256(a.file)
    found = chain.store.find_digest(digest)
    print(f"SHA-256 {digest}")
    if not found:
        print("NOT notarized in this chain (or the file was changed)")
        return 3
    valid = chain.validate_chain(dd.config().get("genesis_hash"))["ok"]
    for t, height in found:
        if height is None:
            print(f"  pending (not yet in a block)  tx {t['id']}")
        else:
            ts = chain.store.get_block(height)["header"]["timestamp"]
            print(f"  notarized in block {height} at {fmt_time(ts)}  tx {t['id']}")
    print(f"chain integrity: {'valid' if valid else 'INVALID – result not trustworthy'}")
    return 0 if valid else 2


def cmd_anchor(dd: DataDir, a):
    from . import anchor
    store = anchor.AnchorStore(dd.ots)
    digest = file_sha256(a.file)
    if store.get(digest) is not None:
        raise CliError("already anchored – run `privchain anchor-update`")
    print("Sending a blinded hash (not the file, not its hash) to the OpenTimestamps calendars …")
    data, ok = anchor.stamp(digest)
    store.put(digest, data)
    print(f"accepted by {len(ok)} calendar(s); proof: {store.path(digest)}")
    print("Bitcoin confirmation usually takes 1–12 hours – then run `privchain anchor-update`.")


def cmd_anchor_update(dd: DataDir, a):
    from . import anchor
    store = anchor.AnchorStore(dd.ots)
    if not store.all():
        print("no anchored files")
    for h in store.all():
        data = store.get(h)
        if not anchor.info(data)["complete"]:
            data, changed = anchor.upgrade(data)
            if changed:
                store.put(h, data)
        i = anchor.info(data)
        state = f"in Bitcoin block {', '.join(map(str, i['bitcoin_heights']))}" if i["complete"] else "pending"
        print(f"{h}  {state}  {store.path(h)}")


def cmd_token(dd: DataDir, a):
    from . import tokens
    chain = open_chain(dd)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet password: ", ENV_WALLET_PW))
    if a.sub == "create":
        t = tokens.create_token(chain, wallet, a.symbol, a.name, a.supply)
        print(f"token {a.symbol} ({a.supply}) created in tx {t['id']} – run `privchain block create`")
    elif a.sub == "send":
        ids = tokens.send(chain, wallet, a.symbol, a.to, a.amount)
        print(f"{len(ids)} transfer(s) queued – run `privchain block create`")
    elif a.sub == "receive":
        print(tokens.receive_address(wallet))
    else:
        rows = tokens.balances(chain.store, wallet)
        for r in rows:
            extra = f"  (incl. pending: {r['pending']})" if r["pending"] != r["confirmed"] else ""
            print(f"{r['symbol']:<9} {r['confirmed']:>16}  {r['name']}{extra}")
        if not rows:
            print("no tokens")


def cmd_cert_verify(dd: DataDir, a):
    from . import certs
    try:
        doc = json.loads(Path(a.file).read_text(encoding="utf-8"))
    except ValueError:
        raise CliError("not a certificate file (invalid JSON)") from None
    r = certs.verify(open_chain(dd).store, doc)
    if r["status"] == "unknown":
        print("NOT registered in this chain – changed, forged, or not yet in a block")
        return 3
    c = r["content"]
    print(f"{c['title']} – {c['holder']}\nissuer: {c['issuer_name']} (self-declared), address {r['issuer']}")
    print(f"registered in block {r['block_height']} at {fmt_time(r['issued_at'])}")
    if not r["issuer_matches_file"]:
        print("WARNING: issuer address in the file does not match the chain")
    if r["status"] == "revoked":
        print(f"REVOKED at {fmt_time(r['revoked_at'])}")
        return 4
    print("VALID")
    return 0


def cmd_tx_show(dd: DataDir, a):
    found = open_chain(dd).store.get_tx(a.id)
    if not found:
        raise CliError("transaction not found")
    t, height = found
    print(json.dumps(t, indent=2, ensure_ascii=False))
    print(f"status: {'confirmed in block ' + str(height) if height is not None else 'pending'}; "
          f"signature valid: {txm.signature_valid(t)}")
    if a.decrypt:
        if "sealed" not in t["payload"]:
            raise CliError("payload is not encrypted")
        print("decrypted:", txm.open_text(getpass.getpass("Passphrase: "), t["payload"]))


def cmd_block_create(dd: DataDir, a):
    chain = open_chain(dd)
    node = Wallet.load(dd.node_key, ask_password("Node key password: ", ENV_NODE_PW))
    b = chain.produce_block(node.first_key())
    print(f"block {b['header']['height']} created with {b['header']['tx_count']} transaction(s)\n  hash {b['hash']}")


def cmd_block_show(dd: DataDir, a):
    s = open_chain(dd).store
    b = s.get_block_by_hash(a.ref) if len(a.ref) == 64 else s.get_block(int(a.ref)) if a.ref.isdigit() else None
    if not b:
        raise CliError("block not found")
    print(json.dumps(b, indent=2, ensure_ascii=False))


def cmd_validate(dd: DataDir, a):
    chain = open_chain(dd)
    rep = chain.validate_chain(dd.config().get("genesis_hash"))
    db_ok = chain.store.integrity_check()
    print(f"database integrity: {db_ok}")
    print(f"blocks checked:     {rep['blocks_checked']}")
    if rep["ok"] and db_ok == "ok":
        print("RESULT: chain is VALID")
        return 0
    for e in rep["errors"]:
        print(f"  ERROR: {e}")
    print("RESULT: chain is INVALID")
    return 2


def cmd_backup(dd: DataDir, a):
    try:
        dest = node.backup(dd, Path(a.dest or node.backup_name()), open_chain(dd).store)
    except FileExistsError as e:
        raise CliError(str(e)) from None
    print(f"backup written to {dest.resolve()} (chain + encrypted wallets + node.json)")


def cmd_restore(dd: DataDir, a):
    src = Path(a.src)
    db = src / dd.db.name if src.is_dir() else src
    check = Blockchain(SQLiteStorage(db, readonly=True))
    pinned = json.loads((src / "node.json").read_text()).get("genesis_hash") if (src / "node.json").exists() \
        else dd.config().get("genesis_hash")
    rep = check.validate_chain(pinned)
    check.store.close()
    if not rep["ok"]:
        raise CliError("backup is invalid, not restored: " + "; ".join(rep["errors"]))
    old = replace_database(db, dd.db)
    if src.is_dir():
        for f in (dd.node_key, dd.user_wallet, dd.config_path):
            if (src / f.name).exists() and not f.exists():
                shutil.copy2(src / f.name, f)
    print(f"restored {rep['blocks_checked']} blocks" + (f"; previous database kept as {old}" if old else ""))


def cmd_explorer(dd: DataDir, a):
    from .explorer import make_server
    open_chain(dd)  # fails early with a clear message if there is no chain
    srv = make_server(dd, "127.0.0.1", a.port)
    print(f"Explorer running at http://127.0.0.1:{srv.server_address[1]}/  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def cmd_wallet_list(dd: DataDir, a):
    w = Wallet.load(dd.user_wallet, ask_password("Wallet password: ", ENV_WALLET_PW))
    for k in w.keys():
        print(f"{k['address']}  {k['label']}")
    if not w.keys():
        print("(no keys yet – they are created per transaction or with `wallet new-address`)")


def cmd_wallet_new(dd: DataDir, a):
    w = Wallet.load(dd.user_wallet, ask_password("Wallet password: ", ENV_WALLET_PW))
    print(txm.address(w.new_key(a.label).public_hex))


def cmd_wallet_passwd(dd: DataDir, a):
    path = dd.node_key if a.node else dd.user_wallet
    w = Wallet.load(path, getpass.getpass("Current password: "))
    new = getpass.getpass("New password: ")
    if getpass.getpass("Repeat: ") != new:
        raise CliError("passwords do not match")
    w.change_password(new)
    print(f"password changed for {path.name}")


def cmd_tamper_demo(dd: DataDir, a):
    """Copies the chain to a temp dir, manipulates the copy, shows that validation catches it."""
    chain = open_chain(dd)
    if chain.store.height() < 1 or chain.store.tx_count() == 0:
        raise CliError("need at least one block with a transaction (tx add + block create)")
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "copy.db"
        chain.store.backup(copy)
        con = sqlite3.connect(copy)
        height, raw = con.execute("SELECT height, raw FROM txs JOIN blocks USING(height) LIMIT 1").fetchone()
        b = json.loads(raw)
        b["txs"][0]["payload"] = {"text": "manipulated!"}
        con.execute("UPDATE blocks SET raw=? WHERE height=?", (json.dumps(b), height))
        con.commit()
        con.close()
        print(f"Manipulated transaction payload in block {height} of a COPY of the chain.")
        s = SQLiteStorage(copy, readonly=True)
        rep = Blockchain(s).validate_chain(dd.config().get("genesis_hash"))
        s.close()
        print("Validation result:", "VALID (unexpected!)" if rep["ok"] else "INVALID")
        for e in rep["errors"]:
            print("  detected:", e)
    print("Your real chain was not modified.")


# -- parser ------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="privchain", description="Private local-first blockchain")
    p.add_argument("--data-dir", default=os.environ.get("PRIVCHAIN_DATA", "privchain-data"),
                   help="data directory (default: ./privchain-data or $PRIVCHAIN_DATA)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create keys and genesis block").set_defaults(fn=cmd_init)
    sub.add_parser("status", help="chain overview").set_defaults(fn=cmd_status)
    sub.add_parser("validate", help="verify the whole chain").set_defaults(fn=cmd_validate)
    sub.add_parser("tamper-demo", help="show tamper detection on a copy").set_defaults(fn=cmd_tamper_demo)

    tx = sub.add_parser("tx", help="transactions").add_subparsers(dest="sub", required=True)
    add = tx.add_parser("add", help="create, sign and queue a data transaction")
    add.add_argument("--text")
    add.add_argument("--file")
    add.add_argument("--encrypt", action="store_true", help="encrypt payload with a passphrase")
    add.add_argument("--from-address", help="reuse an existing address (default: fresh one-time key)")
    add.set_defaults(fn=cmd_tx_add)
    show = tx.add_parser("show", help="show a transaction")
    show.add_argument("id")
    show.add_argument("--decrypt", action="store_true")
    show.set_defaults(fn=cmd_tx_show)

    no = sub.add_parser("notarize", help="store a file's SHA-256 (proof of existence)")
    no.add_argument("file")
    no.add_argument("--again", action="store_true", help="notarize again even if already present")
    no.set_defaults(fn=cmd_notarize)
    ve = sub.add_parser("verify", help="check whether a file is notarized and unchanged")
    ve.add_argument("file")
    ve.set_defaults(fn=cmd_verify)

    an = sub.add_parser("anchor", help="anchor a file's hash in Bitcoin via OpenTimestamps (network!)")
    an.add_argument("file")
    an.set_defaults(fn=cmd_anchor)
    sub.add_parser("anchor-update", help="fetch finished Bitcoin proofs for anchored files (network!)") \
        .set_defaults(fn=cmd_anchor_update)

    tk = sub.add_parser("token", help="own tokens (learning currency, no real value)").add_subparsers(dest="sub", required=True)
    tc = tk.add_parser("create", help="create a token with a fixed supply")
    tc.add_argument("symbol", help="2–8 characters A–Z/0–9, e.g. PUNKT")
    tc.add_argument("name")
    tc.add_argument("supply", type=int)
    ts = tk.add_parser("send", help="send tokens to an address")
    ts.add_argument("symbol")
    ts.add_argument("to")
    ts.add_argument("amount", type=int)
    tr = tk.add_parser("receive", help="print a fresh receiving address")
    tb = tk.add_parser("balance", help="show own balances")
    for sp in (tc, ts, tr, tb):
        sp.set_defaults(fn=cmd_token)

    ce = sub.add_parser("cert", help="certificates").add_subparsers(dest="sub", required=True)
    cv = ce.add_parser("verify", help="check a certificate .json file (exit 0 valid, 3 unknown, 4 revoked)")
    cv.add_argument("file")
    cv.set_defaults(fn=cmd_cert_verify)

    bl = sub.add_parser("block", help="blocks").add_subparsers(dest="sub", required=True)
    bl.add_parser("create", help="produce a block from pending transactions").set_defaults(fn=cmd_block_create)
    bs = bl.add_parser("show", help="show a block by height or hash")
    bs.add_argument("ref")
    bs.set_defaults(fn=cmd_block_show)

    ex = sub.add_parser("explorer", help="start the local web explorer")
    ex.add_argument("--port", type=int, default=8765)
    ex.set_defaults(fn=cmd_explorer)

    bk = sub.add_parser("backup", help="back up chain and encrypted wallets")
    bk.add_argument("dest", nargs="?")
    bk.set_defaults(fn=cmd_backup)
    rs = sub.add_parser("restore", help="restore from a backup directory (validated first)")
    rs.add_argument("src")
    rs.set_defaults(fn=cmd_restore)

    w = sub.add_parser("wallet", help="user wallet").add_subparsers(dest="sub", required=True)
    w.add_parser("list", help="list addresses").set_defaults(fn=cmd_wallet_list)
    wn = w.add_parser("new-address", help="create a new address")
    wn.add_argument("--label", default="")
    wn.set_defaults(fn=cmd_wallet_new)
    wp = w.add_parser("change-password", help="re-encrypt wallet with a new password")
    wp.add_argument("--node", action="store_true", help="change the node key password instead")
    wp.set_defaults(fn=cmd_wallet_passwd)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(DataDir(a.data_dir), a) or 0
    except (CliError, ValidationError, WalletError, StorageError, CryptoError, txm.TxError, AnchorError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    finally:
        while _OPEN:
            _OPEN.pop().close()
