"""Certificates: issue, verify, revoke.

Privacy: the chain only stores SHA-256 of the certificate content plus a random 128-bit salt, signed
by the issuer's key. Names and details stay in the certificate file the holder receives. The salt makes
it impossible to confirm a guessed name ("did Max Muster get this?") from the chain alone.
The issuer's address is the same for all their certificates – that is what makes them attributable.
The issuer *name* inside a certificate is self-declared; only the issuer address is cryptographically bound.
"""
import json
import time
from pathlib import Path

from . import crypto, report
from . import tx as txm
from .chain import Blockchain, ValidationError
from .ledger import Ledger, cert_key
from .serialize import canonical
from .wallet import Wallet

FORMAT = "privchain-certificate"
INDEX_FORMAT = "privchain-certificate-index"
DOMAIN = b"privchain/cert/v1"
DOMAIN_V2 = b"privchain/cert/v2"
FIELDS = {"issuer_name": 80, "title": 120, "holder": 120, "details": 1000, "issued": 10, "salt": 32}


def check_content(c) -> dict:
    """Validates untrusted certificate content (e.g. from a file someone hands you)."""
    if not isinstance(c, dict) or set(c) != set(FIELDS):
        raise ValidationError("Kein PrivChain-Zertifikat (unerwartete Felder).")
    for k, limit in FIELDS.items():
        if not isinstance(c[k], str) or len(c[k]) > limit or (k != "details" and not c[k].strip()):
            raise ValidationError(f"Zertifikatsfeld {k!r} fehlt oder ist zu lang.")
    return c


def digest(content: dict, issuer_public_key: str | None = None) -> str:
    """v1 without issuer key; v2 binds the issuer key, so a copied fingerprint is worthless to anyone else."""
    if issuer_public_key is None:
        return crypto.sha256(DOMAIN + canonical(check_content(content))).hex()
    return crypto.sha256(DOMAIN_V2 + bytes.fromhex(issuer_public_key) + canonical(check_content(content))).hex()


def _ledger_key(doc: dict):
    """(digest, ledger key) of a certificate file, v1 or v2. Raises ValidationError for malformed files."""
    if doc.get("version") == 2:
        pub = doc.get("issuer_public_key")
        if not txm._hex64_lower(pub) or txm.address(pub) != doc.get("issuer_address"):
            raise ValidationError("Aussteller-Schlüssel passt nicht zur Aussteller-Adresse.")
        d = digest(doc.get("content"), pub)
        return d, cert_key(d, doc["issuer_address"])
    d = digest(doc.get("content"))
    return d, cert_key(d)


def issuer_key(wallet: Wallet) -> crypto.SigningKey:
    """One stable issuer identity per wallet (created on first use)."""
    for k in wallet.keys():
        if k["label"] == "issuer":
            return wallet.key_for(k["address"])
    return wallet.new_key("issuer")


def issue(chain: Blockchain, wallet: Wallet, store_dir: Path, issuer_name: str, title: str, holder: str,
          details: str = "") -> dict:
    content = check_content({"issuer_name": issuer_name.strip(), "title": title.strip(), "holder": holder.strip(),
                             "details": details.strip(), "issued": time.strftime("%Y-%m-%d"),
                             "salt": crypto.random_bytes(16).hex()})
    unsupported = getattr(report, "unsupported", None)  # shortcut: guard until P-PDF's report.unsupported is merged
    texts = "".join(content[k] for k in ("issuer_name", "title", "holder", "details"))
    bad = "".join(dict.fromkeys(unsupported(texts))) if unsupported else ""
    if bad:
        raise ValidationError(f"Diese Zeichen kann das PDF noch nicht darstellen: {' '.join(bad)} – bitte umschreiben.")
    key = issuer_key(wallet)
    t = txm.create(key, "cert_issue", {"digest": digest(content, key.public_hex)}, chain=chain.chain_id)
    chain.submit(t)
    doc = {"format": FORMAT, "version": 2, "content": content, "tx": t["id"],
           "issuer_address": txm.address(key.public_hex), "issuer_public_key": key.public_hex}
    _write_index(store_dir, doc)  # the full doc (names, salt) goes only to the caller / export folder
    return doc


def _write_index(store_dir: Path, doc: dict) -> Path:
    """Reduced local copy for the issuer's own list: title + tx, no names, details or salt (GDPR, U5)."""
    index = {"format": INDEX_FORMAT, "version": 1, "tx": doc["tx"], "digest": _ledger_key(doc)[0],
             "cert_version": 2 if doc.get("version") == 2 else 1, "issuer_address": doc.get("issuer_address"),
             "title": doc["content"]["title"], "issued": doc["content"]["issued"]}
    Path(store_dir).mkdir(parents=True, exist_ok=True)
    f = Path(store_dir) / f"{doc['tx']}.json"
    f.write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    return f


def delete_local(store_dir: Path, export_dir: Path | None, tx: str) -> dict:
    """"Lokale Kopie löschen": a legacy full copy is rewritten as reduced index (the index holds no personal data
    and stays, so the certificate can still be revoked); certificate files directly in export_dir whose JSON
    names this tx are deleted with their PDF."""
    if not txm._hex64_lower(tx):
        raise ValidationError("Ungültige Transaktions-ID.")
    f, deleted = Path(store_dir) / f"{tx}.json", []
    reduced = f.exists()
    if reduced:
        old = json.loads(f.read_text(encoding="utf-8"))
        if old.get("format") == FORMAT:
            _write_index(store_dir, old)
    for j in sorted(Path(export_dir).glob("*.json")) if export_dir and Path(export_dir).is_dir() else []:
        try:
            doc = None if j.is_symlink() else json.loads(j.read_text(encoding="utf-8"))
        except (OSError, ValueError):  # foreign or broken file in the user's folder: leave it alone
            continue
        if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("tx") != tx:
            continue
        for p in (j, j.with_suffix(".pdf")):
            if p.is_file() and not p.is_symlink():
                p.unlink()
                deleted.append(str(p))
    return {"reduced": reduced, "deleted": deleted}


def revoke(chain: Blockchain, wallet: Wallet, cert_tx: str) -> dict:
    t = txm.create(issuer_key(wallet), "cert_revoke", {"cert": cert_tx}, chain=chain.chain_id)
    chain.submit(t)  # the ledger refuses unless this wallet's issuer key issued the certificate
    return t


def verify(store, doc) -> dict:
    """Status of a certificate file: valid / revoked / unknown, against confirmed blocks only."""
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ValidationError("Keine PrivChain-Zertifikatsdatei.")
    d, key = _ledger_key(doc)
    version = 2 if doc.get("version") == 2 else 1
    cert = Ledger.from_store(store).certs.get(key)
    if cert is None:
        return {"status": "unknown", "digest": d, "version": version}
    issued = store.get_tx(cert["tx"])
    out = {"status": "revoked" if cert["revoked_by"] else "valid", "digest": d, "issuer": cert["issuer"],
           "issuer_matches_file": doc.get("issuer_address") == cert["issuer"], "tx": cert["tx"],
           "block_height": issued[1], "issued_at": store.get_block(issued[1])["header"]["timestamp"],
           "content": doc["content"], "version": version}
    if cert["revoked_by"]:
        rev = store.get_tx(cert["revoked_by"])
        out["revoked_at"] = store.get_block(rev[1])["header"]["timestamp"]
    return out


def issued_list(store, store_dir: Path) -> list[dict]:
    led = Ledger.from_store(store, include_mempool=True)
    out = []
    for f in sorted(Path(store_dir).glob("*.json")) if Path(store_dir).exists() else []:
        doc = json.loads(f.read_text(encoding="utf-8"))
        legacy = doc.get("format") == FORMAT  # full copy written before 1.12 (names + salt)
        if legacy:
            key, c = _ledger_key(doc)[1], doc["content"]
        else:
            key, c = cert_key(doc["digest"], doc["issuer_address"] if doc.get("cert_version") == 2 else None), doc
        cert = led.certs.get(key)
        out.append({"tx": doc["tx"], "title": c["title"], "holder": c["holder"] if legacy else None,
                    "issued": c["issued"], "legacy_plaintext": legacy,
                    "status": "revoked" if cert and cert["revoked_by"] else "valid" if cert else "unknown"})
    return sorted(out, key=lambda c: (c["issued"], c["tx"]), reverse=True)  # tx: stable order within a day


def safe_name(name: str, fallback: str) -> str:
    """File name for the user's own folder: no path separators or traversal."""
    return "".join(c for c in name if c.isalnum() or c in " ._-()")[:120].strip(" .") or fallback


def export_issued(doc: dict, out_dir: Path) -> list[Path]:
    """Write a freshly issued certificate as JSON + PDF; the tx prefix keeps equal titles apart."""
    stem = safe_name(f"Zertifikat {doc['content']['title']}", "Zertifikat") + f" {doc['tx'][:8]}"
    paths = [Path(out_dir) / f"{stem}.json", Path(out_dir) / f"{stem}.pdf"]
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    paths[0].write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    paths[1].write_bytes(certificate_pdf(doc))
    return paths


def certificate_pdf(doc: dict) -> bytes:
    c = doc["content"]
    blocks = [("title", c["title"]), ("p", "Zertifikat"), ("h", "Ausgestellt für"), ("p", c["holder"])]
    if c["details"]:
        blocks += [("h", "Details"), ("p", c["details"])]
    blocks += [("h", "Aussteller"), ("p", f"{c['issuer_name']} am {c['issued']}"),
               ("p", "Aussteller-Adresse (kryptografische Identität):"), ("mono", doc["issuer_address"]),
               ("h", "Echtheit prüfen"),
               ("p", "Dieses Zertifikat ist in einer PrivChain-Blockchain registriert - dort steht nur ein Fingerabdruck, "
                     "kein Name. Zum Prüfen die zugehörige .json-Datei in PrivChain unter \"Zertifikate -> Prüfen\" öffnen. "
                     "Das Ergebnis zeigt, ob das Zertifikat unverändert, nicht widerrufen und von dieser Aussteller-Adresse "
                     "ausgestellt ist."),
               ("p", "Hinweis: Der Ausstellername ist eine Selbstangabe. Verlässlich ist die Aussteller-Adresse, wenn man "
                     "sie aus einer vertrauenswürdigen Quelle kennt."),
               ("p", "Registrierungs-Transaktion:"), ("mono", doc["tx"])]
    return report.make_pdf(blocks)
