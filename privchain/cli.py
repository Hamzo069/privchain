"""Command line interface:  python -m privchain <command>  (or `privchain <command>`)."""
import argparse
import getpass
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from . import tx as txm
from .chain import Blockchain, ValidationError
from .crypto import CryptoError
from . import node, notary
from .p2p import PeerError
from .node import DataDir
from .anchor import AnchorError
from .backup import RestoreError
from .storage import SQLiteStorage, StorageError
from .wallet import Wallet, WalletError, show_words

ENV_NODE_PW = "PRIVCHAIN_NODE_PASSWORD"
ENV_WALLET_PW = "PRIVCHAIN_WALLET_PASSWORD"
ENV_DEBUG = "PRIVCHAIN_DEBUG"

EXIT_CODES = """Exit-Codes:
  0    OK
  1    Fehler (Eingabe, Datei, Netzwerk, Datenbank, falsches Passwort, abgelehnte Rückfrage)
  2    Aufruf falsch (Befehl/Optionen) – und bei `validate`/`verify`: Blockchain UNGÜLTIG
       (bleibt aus Kompatibilität mit bestehenden Skripten so)
  3    nicht gefunden: `verify` Datei nicht notarisiert, `cert verify` Zertifikat unbekannt
  4    `cert verify`: Zertifikat widerrufen
  70   interner Fehler (vollständige Meldung mit PRIVCHAIN_DEBUG=1)
  130  abgebrochen (Strg+C)"""


class CliError(Exception):
    pass


def ask_password(prompt: str, env: str, confirm: bool = False) -> str:
    # Env vars are a convenience for scripts; they can be read by other processes of the same user.
    if os.environ.get(env):
        return os.environ[env]
    pw = getpass.getpass(prompt)
    if confirm and getpass.getpass("Wiederholen: ") != pw:
        raise CliError("Passwörter stimmen nicht überein.")
    return pw


def fmt_time(ts: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


_OPEN: list[SQLiteStorage] = []  # closed in main(); open handles lock files on Windows


def open_chain(dd: DataDir) -> Blockchain:
    if not dd.db.exists():
        raise CliError(f"Keine Blockchain in {dd.root} – zuerst `privchain init` ausführen.")
    _OPEN.append(SQLiteStorage(dd.db))
    return Blockchain(_OPEN[-1])


# -- commands ----------------------------------------------------------------
def cmd_init(dd: DataDir, a):
    if dd.db.exists() or dd.node_key.exists():
        raise CliError(f"{dd.root} enthält bereits eine Blockchain.")
    print("Passwort für den Node-Schlüssel (schützt den Schlüssel, der Blöcke signiert):")
    node_pw = ask_password("  Passwort: ", ENV_NODE_PW, confirm=True)
    print("Wallet-Passwort (schützt deine Transaktionsschlüssel, darf ein anderes sein):")
    wallet_pw = ask_password("  Passwort: ", ENV_WALLET_PW, confirm=True)
    genesis, words = node.initialize(dd, node_pw, wallet_pw)
    print(f"Blockchain eingerichtet in {dd.root.resolve()}\n  Genesis: {genesis}")
    print("\nWIEDERHERSTELLUNGSWÖRTER – auf Papier notieren, offline aufbewahren, niemals weitergeben:\n")
    for n, w in enumerate(words.split(), 1):
        print(f"  {n:2}. {w}")
    print("\nMit diesen Wörtern lassen sich deine Schlüssel wiederherstellen, wenn Wallet-Dateien oder Passwörter verloren gehen.")


def cmd_status(dd: DataDir, a):
    chain = open_chain(dd)
    s = chain.store
    tip = s.get_block(s.height())
    print(f"Höhe          {s.height()}  ({s.height() + 1} Blöcke)")
    print(f"Transaktionen {s.tx_count()} bestätigt, {s.mempool_count()} ausstehend")
    print(f"Genesis       {chain.genesis['hash']}")
    print(f"Neuester      {tip['hash']}  {fmt_time(tip['header']['timestamp'])}")
    print(f"Datenbank     {dd.db}  Schema v{s.schema_version()}  {s.size_bytes()} Bytes")
    cfg = dd.config()
    if not cfg.get("network_enabled"):
        print("Netzwerk      aus · Daten nur auf diesem PC")
    else:  # the CLI does not run Tor itself: this is the setting of the desktop app
        peers = len(cfg.get("peers", []))
        onion = dd.node_key.exists() or cfg.get("publish_onion") is True
        print(f"Netzwerk      an (Tor, in der Desktop-App) · {peers} Peer{'' if peers == 1 else 's'} · "
              f"Onion-Adresse {'veröffentlicht' if onion else 'nicht veröffentlicht'}")


def cmd_tx_add(dd: DataDir, a):
    chain = open_chain(dd)
    text = Path(a.file).read_text(encoding="utf-8") if a.file else a.text
    if not text or not text.strip():
        raise CliError("--text oder --file angeben (nicht nur Leerzeichen).")
    payload = {"text": text}
    if a.encrypt:
        passphrase = getpass.getpass("Passphrase für den Inhalt (nur an die vorgesehenen Leser weitergeben): ")
        if len(passphrase) < 8:
            raise CliError("Die Passphrase braucht mindestens 8 Zeichen.")
        payload = txm.seal_text(passphrase, text)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    # Privacy default: a fresh one-time key per transaction, so transactions are not linkable by sender.
    key = wallet.key_for(a.from_address) if a.from_address else wallet.new_key("one-time")
    t = txm.create(key, "data", payload, chain=chain.chain_id)
    chain.submit(t)
    print(f"Transaktion {t['id']} zum Mempool hinzugefügt\n  Absenderadresse {txm.address(key.public_hex)}")
    print("`privchain block create` ausführen, um sie in einen Block aufzunehmen.")


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_notarize(dd: DataDir, a):
    chain = open_chain(dd)
    digest = file_sha256(a.file)
    if notary.lookup(chain.store, dd.notary, digest) and not a.again:
        raise CliError("Diese Datei ist bereits notarisiert – siehe `privchain verify` oder --again verwenden.")
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    # I-I1: notarize() also refuses a duplicate itself (race with the app); `again` defaults to False there
    try:
        t, salt = notary.notarize(chain, wallet.new_key("one-time"), digest, dd.notary,
                                  **({"again": True} if a.again else {}))
    except getattr(notary, "AlreadyNotarized", ()):
        raise CliError("Diese Datei ist bereits notarisiert – siehe `privchain verify` oder --again verwenden.") from None
    print(f"SHA-256 {digest}\nNotarisierung {t['id']} zum Mempool hinzugefügt – `privchain block create` ausführen")
    print(f"Salt {salt}\n(gespeichert wird nur ein Fingerabdruck aus Hash und Salt – nicht die Datei, ihr Name oder "
          "ihre Größe. Wer auf einem anderen Node prüfen will, braucht Datei und Salt: privchain verify --salt)")


def cmd_verify(dd: DataDir, a):
    chain = open_chain(dd)
    digest = file_sha256(a.file)
    found = notary.lookup(chain.store, dd.notary, digest, getattr(a, "salt", None))
    print(f"SHA-256 {digest}")
    if not found:
        print("NICHT in dieser Blockchain notarisiert (oder die Datei wurde geändert)")
        return 3
    valid = chain.validate_chain(dd.config().get("genesis_hash"))["ok"]
    for t, height in found:
        if height is None:
            print(f"  ausstehend (noch in keinem Block)  tx {t['id']}")
        else:
            ts = chain.store.get_block(height)["header"]["timestamp"]
            print(f"  notarisiert in Block {height} am {fmt_time(ts)}  tx {t['id']}")
    print(f"Integrität der Blockchain: {'gültig' if valid else 'UNGÜLTIG – Ergebnis nicht vertrauenswürdig'}")
    return 0 if valid else 2


def cmd_anchor(dd: DataDir, a):
    from . import anchor
    store = anchor.AnchorStore(dd.ots)
    digest = file_sha256(a.file)
    if store.get(digest) is not None:
        raise CliError("Bereits verankert – `privchain anchor-update` ausführen.")
    if dd.config().get("network_enabled"):  # the CLI has no Tor; never fall back to a direct connection (U8)
        raise CliError("Netzwerk ist eingeschaltet: Datei in der App verankern (über Tor) "
                       "oder das Netzwerk ausschalten, dann direkt hier.")
    print("Ein verblindeter Hash (nicht die Datei, nicht ihr Hash) geht an die OpenTimestamps-Kalender …")
    data, ok = anchor.stamp(digest)
    store.put(digest, data)
    print(f"Von {len(ok)} Kalender(n) angenommen; Nachweis: {store.path(digest)}")
    print("Die Bitcoin-Bestätigung dauert meist 1–12 Stunden – danach `privchain anchor-update` ausführen.")


def cmd_anchor_update(dd: DataDir, a):
    from . import anchor
    store = anchor.AnchorStore(dd.ots)
    if not store.all():
        print("Keine verankerten Dateien.")
        return
    if dd.config().get("network_enabled"):  # the CLI has no Tor; never fall back to a direct connection (U8)
        raise CliError("Netzwerk ist eingeschaltet: Nachweise in der App aktualisieren (über Tor) "
                       "oder das Netzwerk ausschalten, dann direkt hier.")
    print("Nachweise werden einzeln mit Pausen abgefragt – das dauert etwas.")
    for h, i in zip(store.all(), anchor.refresh_all(store)):
        state = f"in Bitcoin-Block {', '.join(map(str, i['bitcoin_heights']))}" if i["complete"] else "ausstehend"
        print(f"{h}  {state}  {store.path(h)}")


def cmd_token(dd: DataDir, a):
    from . import tokens
    chain = open_chain(dd)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    if a.sub == "create":
        t = tokens.create_token(chain, wallet, a.symbol, a.name, a.supply)
        print(f"Token {a.symbol} ({a.supply}) erstellt in tx {t['id']} – `privchain block create` ausführen")
    elif a.sub == "send":
        ids = tokens.send(chain, wallet, a.symbol, a.to, a.amount)
        print(f"{len(ids)} Überweisung(en) eingereiht – `privchain block create` ausführen")
    elif a.sub == "receive":
        print(tokens.receive_address(wallet))
    else:
        rows = tokens.balances(chain.store, wallet)
        for r in rows:
            extra = f"  (inkl. ausstehend: {r['pending']})" if r["pending"] != r["confirmed"] else ""
            print(f"{r['symbol']:<9} {r['confirmed']:>16}  {r['name']}{extra}")
        if not rows:
            print("Keine Token.")


def cmd_cert_verify(dd: DataDir, a):
    from . import certs
    try:
        doc = json.loads(Path(a.file).read_text(encoding="utf-8"))
    except ValueError:
        raise CliError("Keine Zertifikatsdatei (ungültiges JSON).") from None
    r = certs.verify(open_chain(dd).store, doc)
    if r["status"] == "unknown":
        print("NICHT in dieser Blockchain registriert – geändert, gefälscht oder noch in keinem Block")
        return 3
    c = r["content"]
    print(f"{c['title']} – {c['holder']}\nAussteller: {c['issuer_name']} (eigene Angabe), Adresse {r['issuer']}")
    print(f"registriert in Block {r['block_height']} am {fmt_time(r['issued_at'])}")
    if not r["issuer_matches_file"]:
        print("WARNUNG: Die Aussteller-Adresse in der Datei passt nicht zur Blockchain.")
    if r["status"] == "revoked":
        print(f"WIDERRUFEN am {fmt_time(r['revoked_at'])}")
        return 4
    print("GÜLTIG")
    return 0


def cmd_cert_issue(dd: DataDir, a):
    from . import certs
    if not hasattr(certs, "export_issued"):  # never issue a certificate that cannot be handed over
        raise CliError("Diese Version kann Zertifikate noch nicht exportieren – bitte die App verwenden.")
    chain = open_chain(dd)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    doc = certs.issue(chain, wallet, dd.certs, a.issuer, a.title, a.holder, a.details)
    paths = certs.export_issued(doc, Path(a.out or "."))  # the only time the full certificate exists here (U5)
    print(f"Zertifikat ausgestellt in tx {doc['tx']} – `privchain block create` ausführen")
    for p in paths:
        print(f"  {Path(p).resolve()}")
    print("Diese Dateien gehören dem Empfänger: weitergeben, dann hier löschen – nur sie enthalten Namen und Details.")


def cmd_cert_revoke(dd: DataDir, a):
    from . import certs
    chain = open_chain(dd)
    wallet = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    t = certs.revoke(chain, wallet, a.tx)
    print(f"Widerruf {t['id']} zum Mempool hinzugefügt – `privchain block create` ausführen")


def cmd_tx_show(dd: DataDir, a):
    found = open_chain(dd).store.get_tx(a.id)
    if not found:
        raise CliError("Transaktion nicht gefunden.")
    t, height = found
    print(json.dumps(t, indent=2, ensure_ascii=False))
    print(f"Status: {'bestätigt in Block ' + str(height) if height is not None else 'ausstehend'}; "
          f"Signatur gültig: {txm.signature_valid(t)}")
    if a.decrypt:
        if "sealed" not in t["payload"]:
            raise CliError("Der Inhalt ist nicht verschlüsselt.")
        print("entschlüsselt:", txm.open_text(getpass.getpass("Passphrase: "), t["payload"]))


def cmd_block_create(dd: DataDir, a):
    chain = open_chain(dd)
    node = Wallet.load(dd.node_key, ask_password("Passwort für den Node-Schlüssel: ", ENV_NODE_PW))
    b = chain.produce_block(node.first_key())
    print(f"Block {b['header']['height']} erstellt mit {b['header']['tx_count']} Transaktion(en)\n  Hash {b['hash']}")


def cmd_block_show(dd: DataDir, a):
    s = open_chain(dd).store
    b = s.get_block_by_hash(a.ref) if len(a.ref) == 64 else s.get_block(int(a.ref)) if a.ref.isdigit() else None
    if not b:
        raise CliError("Block nicht gefunden.")
    print(json.dumps(b, indent=2, ensure_ascii=False))


def cmd_validate(dd: DataDir, a):
    chain = open_chain(dd)
    rep = chain.validate_chain(dd.config().get("genesis_hash"))
    db_ok = chain.store.integrity_check()
    print(f"Datenbank-Integrität: {db_ok}")
    print(f"geprüfte Blöcke:      {rep['blocks_checked']}")
    if rep["ok"] and db_ok == "ok":
        print("ERGEBNIS: Blockchain ist GÜLTIG")
        return 0
    for e in rep["errors"]:
        print(f"  FEHLER: {e}")
    print("ERGEBNIS: Blockchain ist UNGÜLTIG")
    return 2


def cmd_backup(dd: DataDir, a):
    try:
        dest = node.backup(dd, Path(a.dest) if a.dest else dd.root / "backups" / node.backup_name(),
                           open_chain(dd).store)
    except FileExistsError as e:
        raise CliError(str(e)) from None
    print(f"Backup geschrieben nach {dest.resolve()} (Blockchain + verschlüsselte Wallets + Einstellungen)")
    if not a.dest:
        print("Es liegt im Datenordner – kopiere es auf einen USB-Stick oder eine externe Festplatte.")


def _confirm(question: str) -> bool:
    try:
        return input(f"{question} [j/N] ").strip().lower() in ("j", "ja", "y", "yes")
    except EOFError:  # no terminal (script): never counts as yes
        return False


def cmd_restore(dd: DataDir, a):
    from . import backup
    src = Path(a.src)
    if not src.exists():
        raise CliError(f"Backup nicht gefunden: {src}")
    info = backup.check(src, dd)
    if not info["ok"]:
        raise CliError("Backup ungültig, nicht wiederhergestellt: " + "; ".join(info["errors"]))
    creator = "node.wallet" in info["contents"]
    if a.onion and not creator:  # D2: the onion identity only comes from a creator backup
        raise CliError("Die Onion-Adresse wird nur aus einem Backup des Erstellers (mit node.wallet) übernommen.")
    onion = info["has_onion"] and creator and a.onion is not False
    print(f"Backup {src.resolve()}: {info['blocks']} Blöcke, enthält {', '.join(info['contents'])}")
    print("Was im Backup ist, ersetzt den aktuellen Stand; das Bisherige wird umbenannt (*.before-restore-…), "
          "nicht gelöscht.")
    if onion:
        print("Die Onion-Adresse wird übernommen. Läuft der alte PC noch, schalte dort das Netzwerk aus – "
              "zwei Nodes mit derselben Onion-Adresse stören sich.")
    if not a.yes and not _confirm("Wiederherstellen?"):
        raise CliError("Abgebrochen – nichts verändert.")
    if dd.initialized and not info["same_chain"]:  # D6: allowed, but only after a second, explicit confirmation
        print(f"ACHTUNG: Das Backup gehört zu einer ANDEREN Blockchain (Genesis {info['genesis']}).")
        if not (a.other_chain or (not a.yes and _confirm("Wirklich zu dieser anderen Blockchain wechseln?"))):
            raise CliError("Abgebrochen – nichts verändert. Ohne Rückfrage geht das nur mit --other-chain.")
    r = backup.restore(dd, src, onion)
    print(f"{r['blocks']} Blöcke wiederhergestellt: {', '.join(map(str, r['restored']))}")
    for old in r["kept_as"]:
        print(f"  bisheriger Stand aufbewahrt als {old}")
    print("Das Netzwerk ist aus – in der App wieder einschalten, wenn du so weit bist.")


def cmd_explorer(dd: DataDir, a):
    from .explorer import make_server
    open_chain(dd)  # fails early with a clear message if there is no chain
    srv = make_server(dd, "127.0.0.1", a.port)
    print(f"Explorer läuft unter http://127.0.0.1:{srv.server_address[1]}/  (Strg+C zum Beenden)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def cmd_wallet_list(dd: DataDir, a):
    w = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    for k in w.keys():
        print(f"{k['address']}  {k['label']}")
    if not w.keys():
        print("(noch keine Schlüssel – sie entstehen pro Transaktion oder mit `wallet new-address`)")


def cmd_wallet_new(dd: DataDir, a):
    w = Wallet.load(dd.user_wallet, ask_password("Wallet-Passwort: ", ENV_WALLET_PW))
    print(txm.address(w.new_key(a.label).public_hex))


def cmd_wallet_passwd(dd: DataDir, a):
    path = dd.node_key if a.node else dd.user_wallet
    w = Wallet.load(path, getpass.getpass("Aktuelles Passwort: "))
    new = getpass.getpass("Neues Passwort: ")
    if getpass.getpass("Wiederholen: ") != new:
        raise CliError("Passwörter stimmen nicht überein.")
    w.change_password(new)
    print(f"Passwort geändert für {path.name}")


def cmd_wallet_words(dd: DataDir, a):
    words = show_words(dd.user_wallet, dd.node_key, ask_password("Wallet-Passwort: ", ENV_WALLET_PW),
                       lambda: ask_password("Passwort für den Node-Schlüssel: ", ENV_NODE_PW))
    print("WIEDERHERSTELLUNGSWÖRTER – niemandem zeigen oder schicken, nicht fotografieren. "
          "Wer sie kennt, hat deine Schlüssel.\n")
    for n, w in enumerate(words.split(), 1):
        print(f"  {n:2}. {w}")


def cmd_tamper_demo(dd: DataDir, a):
    """Copies the chain to a temp dir, manipulates the copy, shows that validation catches it."""
    chain = open_chain(dd)
    if chain.store.height() < 1 or chain.store.tx_count() == 0:
        raise CliError("Mindestens ein Block mit einer Transaktion nötig (tx add + block create).")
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
        print(f"Transaktionsinhalt in Block {height} einer KOPIE der Blockchain manipuliert.")
        s = SQLiteStorage(copy, readonly=True)
        rep = Blockchain(s).validate_chain(dd.config().get("genesis_hash"))
        s.close()
        print("Prüfergebnis:", "GÜLTIG (unerwartet!)" if rep["ok"] else "UNGÜLTIG")
        for e in rep["errors"]:
            print("  erkannt:", e)
    print("Deine echte Blockchain wurde nicht verändert.")


# -- parser ------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="privchain", description="Private local-first blockchain",
                                epilog=EXIT_CODES, formatter_class=argparse.RawDescriptionHelpFormatter)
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
    ve.add_argument("--salt", help="salt from the proof (needed for notarizations made on another node)")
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
    ci = ce.add_parser("issue", help="issue a certificate; writes .json + .pdf for the recipient")
    ci.add_argument("--issuer", required=True, help="issuer name as printed on the certificate")
    ci.add_argument("--title", required=True)
    ci.add_argument("--holder", required=True)
    ci.add_argument("--details", default="")
    ci.add_argument("--out", help="folder for the files (default: current folder)")
    ci.set_defaults(fn=cmd_cert_issue)
    cr = ce.add_parser("revoke", help="revoke a certificate you issued")
    cr.add_argument("tx", help="transaction id of the certificate")
    cr.set_defaults(fn=cmd_cert_revoke)

    bl = sub.add_parser("block", help="blocks").add_subparsers(dest="sub", required=True)
    bl.add_parser("create", help="produce a block from pending transactions").set_defaults(fn=cmd_block_create)
    bs = bl.add_parser("show", help="show a block by height or hash")
    bs.add_argument("ref")
    bs.set_defaults(fn=cmd_block_show)

    ex = sub.add_parser("explorer", help="start the local web explorer")
    ex.add_argument("--port", type=int, default=8765)
    ex.set_defaults(fn=cmd_explorer)

    bk = sub.add_parser("backup", help="back up chain and encrypted wallets")
    bk.add_argument("dest", nargs="?", help="target folder (default: <data-dir>/backups/privchain-backup-...)")
    bk.set_defaults(fn=cmd_backup)
    rs = sub.add_parser("restore", help="restore from a backup directory (validated first)")
    rs.add_argument("src")
    rs.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    rs.add_argument("--onion", action=argparse.BooleanOptionalAction, default=None,
                    help="take over the onion address (default: yes for a creator backup with node.wallet)")
    rs.add_argument("--other-chain", action="store_true",
                    help="allow a backup of a different blockchain (second confirmation)")
    rs.set_defaults(fn=cmd_restore)

    w = sub.add_parser("wallet", help="user wallet").add_subparsers(dest="sub", required=True)
    w.add_parser("list", help="list addresses").set_defaults(fn=cmd_wallet_list)
    wn = w.add_parser("new-address", help="create a new address")
    wn.add_argument("--label", default="")
    wn.set_defaults(fn=cmd_wallet_new)
    wp = w.add_parser("change-password", help="re-encrypt wallet with a new password")
    wp.add_argument("--node", action="store_true", help="change the node key password instead")
    wp.set_defaults(fn=cmd_wallet_passwd)
    wo = w.add_parser("words", help="recovery words").add_subparsers(dest="words_sub", required=True)
    wo.add_parser("show", help="show the recovery words (wallet + node password)").set_defaults(fn=cmd_wallet_words)
    return p


# writers refused while a join waits for the genesis confirmation (same gate as the app)
_WRITES = {cmd_tx_add, cmd_notarize, cmd_token, cmd_cert_issue, cmd_cert_revoke, cmd_block_create,
           cmd_anchor, cmd_anchor_update, cmd_restore}


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        dd = DataDir(a.data_dir)
        if dd.join_pending and a.fn in _WRITES and getattr(a, "sub", "") not in ("balance", "receive"):
            raise CliError("Beitritt noch nicht bestätigt: Prüfe den Genesis-Hash in der App und bestätige ihn "
                           "(oder brich den Beitritt ab), dann geht das wieder.")
        return a.fn(dd, a) or 0
    except (CliError, ValidationError, WalletError, StorageError, CryptoError, txm.TxError, AnchorError,
            PeerError, RestoreError, sqlite3.Error, ValueError) as e:
        print(f"Fehler: {e}", file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"Fehler: Datei nicht gefunden: {e.filename}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"Fehler: {e.strerror or e}" + (f": {e.filename}" if e.filename else ""), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAbgebrochen.", file=sys.stderr)
        return 130
    except Exception as e:
        if os.environ.get(ENV_DEBUG) == "1":
            raise
        print(f"Interner Fehler ({type(e).__name__}): {e}. Mit {ENV_DEBUG}=1 erscheint die vollständige Meldung.",
              file=sys.stderr)
        return 70
    finally:
        while _OPEN:
            _OPEN.pop().close()
