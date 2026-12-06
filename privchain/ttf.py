"""Minimal TrueType reader + subsetter for embedding a font in a PDF (stdlib only).

Subsetting keeps every glyph slot (so glyph id == CID stays stable) but empties the glyf entries
that are not used; composite glyphs pull in their components.
"""
import struct


class Font:
    def __init__(self, data: bytes):
        self.data = data
        n = struct.unpack(">H", data[4:6])[0]
        self.tables = {}
        for i in range(n):
            tag, _, off, ln = struct.unpack(">4sIII", data[12 + 16 * i:28 + 16 * i])
            self.tables[tag.decode("latin-1")] = data[off:off + ln]
        head, hhea, maxp = self.tables["head"], self.tables["hhea"], self.tables["maxp"]
        self.upem = struct.unpack(">H", head[18:20])[0]
        self.bbox = struct.unpack(">4h", head[36:44])
        self.ascent, self.descent = struct.unpack(">hh", hhea[4:8])
        self.num_glyphs = struct.unpack(">H", maxp[4:6])[0]
        n_hm = struct.unpack(">H", hhea[34:36])[0]
        hmtx = self.tables["hmtx"]
        adv = [struct.unpack(">H", hmtx[4 * i:4 * i + 2])[0] for i in range(n_hm)]
        self.advances = adv + [adv[-1]] * (self.num_glyphs - n_hm)
        long_loca = struct.unpack(">h", head[50:52])[0] == 1
        loca = self.tables["loca"]
        if long_loca:
            self.loca = list(struct.unpack(">%dI" % (self.num_glyphs + 1), loca[:4 * (self.num_glyphs + 1)]))
        else:
            self.loca = [2 * v for v in struct.unpack(">%dH" % (self.num_glyphs + 1), loca[:2 * (self.num_glyphs + 1)])]
        self.cmap = self._cmap(self.tables["cmap"]) if "cmap" in self.tables else {}  # subsets carry none

    @staticmethod
    def _cmap(t: bytes) -> dict[int, int]:
        subs = {}
        for i in range(struct.unpack(">H", t[2:4])[0]):
            pid, eid, off = struct.unpack(">HHI", t[4 + 8 * i:12 + 8 * i])
            subs[(pid, eid, struct.unpack(">H", t[off:off + 2])[0])] = off
        out = {}
        off = subs.get((3, 10, 12)) or subs.get((0, 4, 12)) or subs.get((0, 6, 12))
        if off is not None:  # format 12: segmented coverage, includes characters beyond the BMP
            for i in range(struct.unpack(">I", t[off + 12:off + 16])[0]):
                start, end, gid = struct.unpack(">III", t[off + 16 + 12 * i:off + 28 + 12 * i])
                for c in range(start, end + 1):
                    out[c] = gid + c - start
            return out
        off = subs.get((3, 1, 4)) or subs.get((0, 3, 4))
        if off is None:
            raise ValueError("no Unicode cmap")
        seg2 = struct.unpack(">H", t[off + 6:off + 8])[0]
        ends, starts = off + 14, off + 16 + seg2
        deltas, ranges = starts + seg2, starts + 2 * seg2
        for s in range(seg2 // 2):
            end = struct.unpack(">H", t[ends + 2 * s:ends + 2 * s + 2])[0]
            start = struct.unpack(">H", t[starts + 2 * s:starts + 2 * s + 2])[0]
            delta = struct.unpack(">h", t[deltas + 2 * s:deltas + 2 * s + 2])[0]
            ro_pos = ranges + 2 * s
            ro = struct.unpack(">H", t[ro_pos:ro_pos + 2])[0]
            for c in range(start, min(end, 0xFFFE) + 1):
                if ro == 0:
                    gid = (c + delta) & 0xFFFF
                else:
                    p = ro_pos + ro + 2 * (c - start)
                    gid = struct.unpack(">H", t[p:p + 2])[0]
                    gid = (gid + delta) & 0xFFFF if gid else 0
                if gid:
                    out[c] = gid
        return out

    def glyph(self, ch: str) -> int:
        return self.cmap.get(ord(ch), 0)

    def width(self, text: str, size: float) -> float:
        return sum(self.advances[self.glyph(c)] for c in text) * size / self.upem

    def _glyf(self, gid: int) -> bytes:
        return self.tables["glyf"][self.loca[gid]:self.loca[gid + 1]]

    def subset(self, gids) -> bytes:
        """Font program with only `gids` (+ .notdef and composite components) drawn; ids unchanged."""
        keep, todo = set(), {0, *gids}
        while todo:
            g = todo.pop()
            if g in keep or g >= self.num_glyphs:
                continue
            keep.add(g)
            d = self._glyf(g)
            if len(d) >= 10 and struct.unpack(">h", d[:2])[0] < 0:  # composite: follow components
                p, more = 10, True
                while more:
                    flags, comp = struct.unpack(">HH", d[p:p + 4])
                    todo.add(comp)
                    p += 4 + (4 if flags & 1 else 2)
                    p += 8 if flags & 0x80 else 4 if flags & 0x40 else 2 if flags & 0x8 else 0
                    more = bool(flags & 0x20)
        glyf, loca = bytearray(), []
        for g in range(self.num_glyphs):
            loca.append(len(glyf))
            if g in keep:
                glyf += self._glyf(g)
                glyf += b"\0" * (-len(glyf) % 4)
        loca.append(len(glyf))
        head = bytearray(self.tables["head"])
        head[8:12] = b"\0\0\0\0"  # checkSumAdjustment, set below
        head[50:52] = struct.pack(">h", 1)  # long loca
        tables = {k: self.tables[k] for k in ("cvt ", "fpgm", "prep", "hhea", "hmtx", "maxp") if k in self.tables}
        tables.update({"head": bytes(head), "glyf": bytes(glyf), "loca": struct.pack(">%dI" % len(loca), *loca)})
        return _build(tables)


def _checksum(b: bytes) -> int:
    b += b"\0" * (-len(b) % 4)
    return sum(struct.unpack(">%dI" % (len(b) // 4), b)) & 0xFFFFFFFF


def _build(tables: dict[str, bytes]) -> bytes:
    n = len(tables)
    es = n.bit_length() - 1
    out = bytearray(struct.pack(">IHHHH", 0x00010000, n, 16 << es, es, 16 * n - (16 << es)))
    off, body, head_at = 12 + 16 * n, bytearray(), 0
    for tag in sorted(tables):
        t = tables[tag]
        if tag == "head":
            head_at = off + len(body)
        out += struct.pack(">4sIII", tag.encode("latin-1"), _checksum(t), off + len(body), len(t))
        body += t + b"\0" * (-len(t) % 4)
    font = bytearray(out + body)
    font[head_at + 8:head_at + 12] = struct.pack(">I", (0xB1B0AFBA - _checksum(bytes(font))) & 0xFFFFFFFF)
    return bytes(font)
