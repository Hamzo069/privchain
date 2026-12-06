"""One-page PDF proof report, written without extra dependencies.

Plain PDF 1.4. Text is set in the bundled DejaVu Sans (embedded as a subset, Type0/Identity-H with a ToUnicode
map, so Polish, Turkish, Cyrillic etc. work and stay copyable); hex values use the built-in Courier. If the font
files are missing or damaged, the built-in Helvetica (WinAnsi, cp1252) is used and other characters become "?".
shortcut: no automatic page break - long content is cut at the page end; fine for this fixed report.
"""
import functools
import hashlib
import struct
import time
import zlib
from pathlib import Path

from . import ttf

PAGE_W, PAGE_H, MARGIN = 595, 842, 56  # A4 in points
STYLES = {"title": ("F2", 18, 28), "h": ("F2", 12, 22), "p": ("F1", 10, 14), "mono": ("F3", 8.5, 12)}
WRAP = {"title": 50, "h": 80, "p": 95, "mono": 92}  # characters per line for the built-in fonts
TYPE1 = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}
# DejaVu Sans 2.37 from the official release github.com/dejavu-fonts/dejavu-fonts (dejavu-fonts-ttf-2.37.tar.bz2,
# sha256 fa9ca4d13871dd122f61258a80d01751d603b4d3ee14095d65453b4e846e17d7; the release publishes no checksum).
# File hashes are checked before parsing, so only these exact files are ever read. License: fonts/LICENSE-DejaVu.txt
TTF = {"F1": ("DejaVuSans", "7da195a74c55bef988d0d48f9508bd5d849425c1770dba5d7bfc6ce9ed848954"),
       "F2": ("DejaVuSans-Bold", "e6476c1b80502924294eed40894c5b18e06c181444ca953e5334262df9c27724")}
FONT_DIR = Path(__file__).with_name("fonts")


@functools.cache
def _fonts() -> dict:
    """{"F1": Font, "F2": Font}, or {} if the bundled fonts are missing or not the pinned files."""
    try:
        out = {}
        for key, (name, sha) in TTF.items():
            data = (FONT_DIR / f"{name}.ttf").read_bytes()
            if hashlib.sha256(data).hexdigest() != sha:
                return {}
            out[key] = ttf.Font(data)
        return out
    except (OSError, ValueError, KeyError, IndexError, struct.error):
        return {}


def unsupported(text: str) -> str:
    """The distinct characters of `text` the PDF cannot show (they would become "?"); "" if all are fine."""
    fonts = _fonts()
    if fonts:
        bad = (c for c in text if not c.isspace() and not all(f.glyph(c) for f in fonts.values()))
    else:
        bad = (c for c in text if c != "?" and c.encode("cp1252", "replace") == b"?")
    return "".join(dict.fromkeys(bad))


def _esc(text: str) -> bytes:
    raw = text.encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _wrap(text: str, max_w: float, measure) -> list[str]:
    lines, cur = [], ""
    for word in text.split():
        cand = f"{cur} {word}" if cur else word
        if measure(cand) <= max_w:
            cur = cand
            continue
        if cur:
            lines.append(cur)
        cur = word
        while len(cur) > 1 and measure(cur) > max_w:  # break words longer than a line
            i = len(cur) - 1
            while i > 1 and measure(cur[:i]) > max_w:
                i -= 1
            lines.append(cur[:i])
            cur = cur[i:]
    return lines + [cur] if cur or not lines else lines


def _embed(f: ttf.Font, name: str, used: dict[int, str], add) -> int:
    """Type0 font for the glyphs in `used` (glyph id -> character); returns its object number."""
    gids = sorted(used)
    tag = "".join(chr(65 + b % 26) for b in hashlib.sha256(repr(gids).encode()).digest()[:6])
    base = f"{tag}+{name}".encode()
    k = 1000 / f.upem
    prog = f.subset(gids)
    packed = zlib.compress(prog, 9)
    ff = add(b"<< /Length %d /Length1 %d /Filter /FlateDecode >>\nstream\n%s\nendstream"
             % (len(packed), len(prog), packed))
    desc = add(b"<< /Type /FontDescriptor /FontName /%s /Flags 32 /FontBBox [%s] /ItalicAngle 0 /Ascent %d "
               b"/Descent %d /CapHeight %d /StemV 80 /FontFile2 %d 0 R >>"
               % (base, " ".join(str(round(v * k)) for v in f.bbox).encode(), round(f.ascent * k),
                  round(f.descent * k), round(f.ascent * k), ff))
    widths = b" ".join(b"%d [%d]" % (g, round(f.advances[g] * k)) for g in gids)
    cid = add(b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) "
              b"/Ordering (Identity) /Supplement 0 >> /FontDescriptor %d 0 R /CIDToGIDMap /Identity /W [%s] >>"
              % (base, desc, widths))
    pairs = [b"<%04X> <%s>" % (g, used[g].encode("utf-16-be").hex().upper().encode()) for g in gids]
    chunks = b"".join(b"%d beginbfchar\n%s\nendbfchar\n" % (len(pairs[i:i + 100]), b"\n".join(pairs[i:i + 100]))
                      for i in range(0, len(pairs), 100))
    cmap = (b"/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CIDSystemInfo << /Registry (Adobe) "
            b"/Ordering (UCS) /Supplement 0 >> def\n/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n"
            b"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n%sendcmap\n"
            b"CMapName currentdict /CMap defineresource pop\nend\nend" % chunks)
    tu = add(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(cmap), cmap))
    return add(b"<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%d 0 R] "
               b"/ToUnicode %d 0 R >>" % (base, cid, tu))


def make_pdf(blocks: list[tuple[str, str]]) -> bytes:
    """blocks: [(style, text)] with style in STYLES; text is wrapped automatically."""
    fonts = _fonts()
    used = {k: {} for k in fonts}
    ops, y = [], PAGE_H - MARGIN
    for style, text in blocks:
        key, size, lead = STYLES[style]
        f = fonts.get(key)
        if f:
            text = "".join(c if c.isspace() or f.glyph(c) else "?" for c in text)
            measure = functools.partial(f.width, size=size)
        else:
            measure = lambda s, n=WRAP[style]: len(s) * (PAGE_W - 2 * MARGIN) / n
        if style == "h":
            y -= 6
        for line in _wrap(text, PAGE_W - 2 * MARGIN, measure):
            if y < MARGIN:
                break
            if f:
                used[key].update((f.glyph(c), c) for c in line)
                shown = b"<%s>" % "".join("%04X" % f.glyph(c) for c in line).encode()
            else:
                shown = b"(%s)" % _esc(line)
            ops.append(b"BT /%s %s Tf %d %d Td %s Tj ET" % (key.encode(), str(size).encode(), MARGIN, y, shown))
            y -= lead
    content = b"\n".join(ops)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None,
            b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content)]

    def add(obj: bytes) -> int:
        objs.append(obj)
        return len(objs)

    refs = {k: _embed(fonts[k], TTF[k][0], used[k], add) if k in fonts else
            add(b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % v.encode())
            for k, v in TYPE1.items()}
    objs[2] = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents 4 0 R /Resources << /Font << %s >> >> >>"
               % (PAGE_W, PAGE_H, b" ".join(b"/%s %d 0 R" % (k.encode(), n) for k, n in refs.items())))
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
         *([("p", "Zeichen im Namen, die die Schrift dieses Berichts nicht enthält, sind als ? dargestellt.")]
           if unsupported(file_name) else []),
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
