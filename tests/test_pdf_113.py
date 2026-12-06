import re
import struct
import unittest
import zlib
from unittest import mock

from privchain import report, ttf
from privchain.certs import certificate_pdf

NAME = "Łukasz Öztürk Жуков"


def objects(pdf: bytes) -> dict[int, bytes]:
    """Objects by number, read through the xref table (fails if any offset is wrong)."""
    xref = int(pdf.rsplit(b"startxref\n", 1)[1].split()[0])
    assert pdf[xref:].startswith(b"xref\n0 ")
    count = int(pdf[xref + 7:].split()[0])
    rows = pdf[xref:].split(b"\n")[3:2 + count]
    out = {}
    for n, row in enumerate(rows, 1):
        off = int(row[:10])
        assert pdf[off:].startswith(b"%d 0 obj\n" % n), n
        out[n] = pdf[off:pdf.index(b"\nendobj\n", off)]
    return out


def stream(obj: bytes) -> bytes:
    data = obj[obj.index(b"stream\n") + 7:obj.rindex(b"\nendstream")]
    assert len(data) == int(re.search(rb"/Length (\d+)", obj).group(1))
    return zlib.decompress(data) if b"/FlateDecode" in obj else data


def extract(pdf: bytes) -> list[str]:
    """Text lines decoded via each font's ToUnicode map (no PDF library needed)."""
    objs = objects(pdf)
    page = next(o for o in objs.values() if b"/Type /Page " in o)
    maps = {}
    for key, n in re.findall(rb"/(F\d) (\d+) 0 R", page):
        font = objs[int(n)]
        if b"/ToUnicode" in font:
            cmap = stream(objs[int(re.search(rb"/ToUnicode (\d+) 0 R", font).group(1))])
            maps[key] = {int(g, 16): bytes.fromhex(u.decode()).decode("utf-16-be")
                         for g, u in re.findall(rb"<([0-9A-F]{4})> <([0-9A-F]+)>", cmap)}
    content = stream(objs[4])
    lines = []
    for key, hexstr in re.findall(rb"/(F\d) [\d.]+ Tf \d+ \d+ Td <([0-9A-F]*)> Tj", content):
        cids = [int(hexstr[i:i + 4], 16) for i in range(0, len(hexstr), 4)]
        lines.append("".join(maps[key][c] for c in cids))
    return lines


class EmbeddedFontTest(unittest.TestCase):
    def cert(self, holder=NAME, title="Teilnahme Kurs"):
        return certificate_pdf({"content": {"title": title, "holder": holder, "details": "",
                                            "issuer_name": "Verein", "issued": "2026-01-02"},
                                "issuer_address": "ab" * 20, "tx": "cd" * 32})

    def test_unicode_name_round_trips(self):
        pdf = self.cert(title="Kurs für Ğ ş İ")
        self.assertIn(b"/FontFile2", pdf)
        self.assertIn(b"/ToUnicode", pdf)
        self.assertIn(b"/Encoding /Identity-H", pdf)
        lines = extract(pdf)
        self.assertIn(NAME, lines)
        self.assertIn("Kurs für Ğ ş İ", lines)
        self.assertNotIn(b"?", stream(objects(pdf)[4]).replace(b"Tj", b""))
        self.assertLess(len(pdf), 100_000)

    def test_embedded_program_draws_used_glyphs(self):
        objs = objects(self.cert())
        fonts = [ttf.Font(stream(o)) for o in objs.values() if b"/Length1" in o]
        self.assertEqual(len(fonts), 2)  # regular + bold
        full = report._fonts()["F1"]
        sub = next(f for f in fonts if f.num_glyphs == full.num_glyphs)
        for ch in "ŁÖüЖ":  # glyph ids unchanged, outline kept
            g = full.glyph(ch)
            self.assertTrue(g)
            self.assertEqual(sub._glyf(g), full._glyf(g))
        self.assertEqual(sub._glyf(full.glyph("ω")), b"")  # unused glyph dropped

    def test_cmap_format4_matches_format12(self):
        font = report._fonts()["F1"]
        t = font.tables["cmap"]
        recs = [t[4 + 8 * i:12 + 8 * i] for i in range(struct.unpack(">H", t[2:4])[0])]
        fmt4 = [r for r in recs if struct.unpack(">H", t[struct.unpack(">I", r[4:])[0]:][:2])[0] == 4]
        only4 = ttf.Font._cmap(t[:2] + struct.pack(">H", len(fmt4)) + b"".join(fmt4) + t[4 + 8 * len(fmt4):])
        self.assertEqual(only4, {c: g for c, g in font.cmap.items() if c < 0xFFFF})

    def test_unsupported(self):
        self.assertEqual(report.unsupported(NAME + " äöüß é"), "")
        # DejaVu Sans 2.37 has 😀 (U+1F600); CJK and newer emoji are missing
        self.assertEqual(report.unsupported("a中b🦊中 😀"), "中🦊")

    def test_proof_report_marks_replaced_characters(self):
        pdf = report.proof_report("Foto 🦊.jpg", "ab" * 32, [], None, None, True)
        lines = extract(pdf)
        self.assertIn("Name (nur in diesem Bericht, nirgends gespeichert): Foto ?.jpg", lines)
        self.assertTrue(any("als ? dargestellt" in line for line in lines))
        self.assertFalse(any("als ? dargestellt" in line for line in extract(
            report.proof_report("Łódź.pdf", "ab" * 32, [], None, None, True))))

    def test_fallback_without_font_files(self):
        with mock.patch.object(report, "_fonts", return_value={}):
            self.assertEqual(report.unsupported(NAME), "ŁЖуков")
            pdf = self.cert()
        objects(pdf)
        self.assertNotIn(b"/FontFile2", pdf)
        self.assertIn(b"/BaseFont /Helvetica", pdf)

    def test_tampered_font_is_not_used(self):
        report._fonts.cache_clear()
        try:
            with mock.patch("pathlib.Path.read_bytes", return_value=b"\0" * 64):
                self.assertEqual(report._fonts(), {})
        finally:
            report._fonts.cache_clear()
        self.assertTrue(report._fonts())

    def test_wrap_uses_font_widths(self):
        lines = extract(self.cert(holder="W" * 60 + " " + "i" * 100))
        self.assertTrue(lines[4].endswith(" " + "i" * 100))  # narrow letters: 100 fit on one line
        self.assertGreater(sum(line.startswith("W") for line in lines), 1)  # wide ones are broken


if __name__ == "__main__":
    unittest.main()
