"""One-page PDF proof report, written without extra dependencies.

Plain PDF 1.4 with the built-in Helvetica fonts (WinAnsi encoding, so German umlauts work).
shortcut: no automatic page break - long content is cut at the page end; fine for this fixed report.
"""
import textwrap
import time

PAGE_W, PAGE_H, MARGIN = 595, 842, 56  # A4 in points
STYLES = {"title": ("F2", 18, 28), "h": ("F2", 12, 22), "p": ("F1", 10, 14), "mono": ("F3", 8.5, 12)}
WRAP = {"title": 50, "h": 80, "p": 95, "mono": 92}


def _esc(text: str) -> bytes:
    raw = text.encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def make_pdf(blocks: list[tuple[str, str]]) -> bytes:
    """blocks: [(style, text)] with style in STYLES; text is wrapped automatically."""
    ops, y = [], PAGE_H - MARGIN
    for style, text in blocks:
        font, size, lead = STYLES[style]
        if style == "h":
            y -= 6
        for line in textwrap.wrap(text, WRAP[style], break_long_words=True) or [""]:
            if y < MARGIN:
                break
            ops.append(b"BT /%s %s Tf %d %d Td (%s) Tj ET" % (font.encode(), str(size).encode(), MARGIN, y, _esc(line)))
            y -= lead
    content = b"\n".join(ops)
    fonts = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents 4 0 R /Resources << /Font << %s >> >> >>"
        % (PAGE_W, PAGE_H, b" ".join(b"/%s %d 0 R" % (k.encode(), 5 + i) for i, k in enumerate(fonts))),
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
    ] + [b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % f.encode()
         for f in fonts.values()]
    out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    for n, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (n, obj)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def fmt(ts: int) -> str:
    return time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(ts))


def proof_report(file_name: str, sha256: str, records: list[dict], anchor_info: dict | None,
                 verification: dict | None, chain_valid: bool) -> bytes:
    b = [("title", "Nachweis über die Existenz einer Datei"),
         ("p", f"Erstellt am {fmt(int(time.time()))} mit PrivChain."),
         ("h", "Datei"),
         ("p", f"Name (nur in diesem Bericht, nirgends gespeichert): {file_name or 'nicht angegeben'}"),
         ("p", "SHA-256-Fingerabdruck:"), ("mono", sha256),
         ("h", "1. Notarisierung in der eigenen PrivChain-Blockchain")]
    confirmed = [r for r in records if r["status"] == "confirmed"]
    if confirmed:
        r = confirmed[0]
        b += [("p", f"Notarisiert in Block {r['block_height']} am {fmt(r['block_timestamp'])}."),
              ("p", "Transaktion:"), ("mono", r["tx_id"])]
        if r.get("salt"):  # v2: the chain holds only a salted fingerprint
            b += [("p", "Salt (für die Prüfung durch Dritte):"), ("mono", r["salt"]),
                  ("p", "Ohne diesen Salt lässt sich die Notarisierung nicht nachprüfen. Er steht auch in der "
                        "Datei \"Nachweis.json\" neben diesem Bericht.")]
        b += [("p", "Integrität der Kette beim Erstellen dieses Berichts: " + ("gültig." if chain_valid else "UNGÜLTIG.")),
              ("p", "Hinweis: Diese Zeitangabe stammt aus einer privat betriebenen Blockchain und ist allein kein "
                    "Beweis gegenüber Dritten.")]
    else:
        b += [("p", "Nicht in der eigenen Blockchain notarisiert.")]
    b += [("h", "2. Verankerung in der Bitcoin-Blockchain (OpenTimestamps)")]
    if anchor_info and anchor_info.get("complete"):
        b += [("p", f"Verankert in Bitcoin-Block {', '.join(map(str, anchor_info['bitcoin_heights']))}.")]
        if verification:
            b += [("p", f"Von PrivChain selbst geprüft: Bitcoin-Block {verification['height']} vom "
                        f"{fmt(verification['time'])}. Blockheader von {' und '.join(verification['sources'])} "
                        "übereinstimmend, Proof-of-Work und Merkle-Wurzel geprüft."),
                  ("p", "Damit ist belegt: Die Datei existierte spätestens zu diesem Zeitpunkt in genau dieser Form.")]
        else:
            b += [("p", "Noch nicht selbst gegen Bitcoin geprüft (in der App: \"Mit Bitcoin prüfen\").")]
        b += [("h", "So kann jeder den Nachweis unabhängig prüfen"),
              ("p", "1. Die Originaldatei und die zugehörige .ots-Datei bereitlegen (liegt neben diesem Bericht)."),
              ("p", "2. Auf https://opentimestamps.org beide Dateien in das Prüffeld ziehen, oder mit dem "
                    "Kommandozeilenwerkzeug: ots verify <datei>.ots"),
              ("p", "3. Angezeigt wird der Bitcoin-Block und sein Datum. Weder PrivChain noch dem Ersteller dieses "
                    "Berichts muss dabei vertraut werden.")]
    elif anchor_info:
        b += [("p", "Verankerung beantragt, Bitcoin-Bestätigung steht noch aus.")]
    else:
        b += [("p", "Nicht in Bitcoin verankert.")]
    b += [("h", "Was dieser Nachweis nicht aussagt"),
          ("p", "Er belegt nicht, wer die Datei erstellt hat oder ob ihr Inhalt wahr ist - nur, dass genau diese Datei "
                "spätestens zum genannten Zeitpunkt existierte. Schon eine minimale Änderung der Datei ergibt einen "
                "anderen Fingerabdruck.")]
    return make_pdf(b)
