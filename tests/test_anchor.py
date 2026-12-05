import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.timestamp import Timestamp

from privchain import anchor

H = hashlib.sha256(b"dokument").hexdigest()


class FakeCalendar:
    """Behaves like a calendar server: pending on submit, Bitcoin proof once `ready`."""
    ready = False
    submitted = []
    fail = set()

    def __init__(self, url):
        self.url = url

    def submit(self, msg, timeout=None):
        if self.url in self.fail:
            raise OSError("offline")
        FakeCalendar.submitted.append(msg)
        t = Timestamp(msg)
        t.ops.add(OpSHA256()).attestations.add(PendingAttestation(self.url))
        return t

    def get_timestamp(self, commitment, timeout=None):
        if not FakeCalendar.ready:
            raise KeyError("not found")
        t = Timestamp(commitment)
        t.ops.add(OpSHA256()).attestations.add(BitcoinBlockHeaderAttestation(870123))
        return t


def fake_calendars():
    FakeCalendar.ready, FakeCalendar.submitted, FakeCalendar.fail = False, [], set()
    return mock.patch.object(anchor, "_calendar", FakeCalendar)


class AnchorTest(unittest.TestCase):
    def test_stamp_upgrade_cycle(self):
        with fake_calendars():
            data, ok = anchor.stamp(H)
            self.assertEqual(len(ok), 3)
            self.assertEqual(anchor.info(data), {"file_sha256": H, "complete": False, "bitcoin_heights": [],
                                                 "pending_calendars": sorted(anchor.CALENDARS)})
            self.assertEqual(anchor.upgrade(data), (data, False))     # not ready yet
            FakeCalendar.ready = True
            up, changed = anchor.upgrade(data)
            self.assertTrue(changed)
            self.assertEqual(anchor.info(up)["bitcoin_heights"], [870123])
            self.assertEqual(anchor.upgrade(up), (up, False))         # complete -> no more requests

    def test_privacy_calendars_never_see_file_hash(self):
        with fake_calendars():
            anchor.stamp(H)
            anchor.stamp(H)
        self.assertNotIn(bytes.fromhex(H), FakeCalendar.submitted)
        self.assertEqual(len(set(FakeCalendar.submitted)), 2)  # fresh nonce per stamp -> unlinkable

    def test_partial_and_total_calendar_failure(self):
        with fake_calendars():
            FakeCalendar.fail = {anchor.CALENDARS[0], anchor.CALENDARS[1]}
            self.assertEqual(len(anchor.stamp(H)[1]), 1)
            FakeCalendar.fail = set(anchor.CALENDARS)
            with self.assertRaises(anchor.AnchorError):
                anchor.stamp(H)

    def test_upgrade_ignores_unknown_calendar_urls(self):
        """A crafted proof must not make us contact arbitrary URLs."""
        contacted = []

        class Spy(FakeCalendar):
            def __init__(self, url):
                contacted.append(url)
                super().__init__(url)

        with fake_calendars():
            data, _ = anchor.stamp(H, calendars=("https://evil.example",))
        self.assertEqual(anchor.info(data)["pending_calendars"], ["https://evil.example"])
        with mock.patch.object(anchor, "_calendar", Spy):
            anchor.upgrade(data)
        self.assertEqual(contacted, [])

    def test_store(self):
        with tempfile.TemporaryDirectory() as d, fake_calendars():
            store = anchor.AnchorStore(Path(d) / "ots")
            self.assertEqual(store.all(), [])
            data, _ = anchor.stamp(H)
            store.put(H, data)
            self.assertEqual(store.get(H), data)
            self.assertEqual(store.all(), [H])
            with self.assertRaises(anchor.AnchorError):
                store.put("ab" * 32, data)            # proof for another file
            with self.assertRaises(anchor.AnchorError):
                store.path("../../etc/passwd")
            with self.assertRaises(anchor.AnchorError):
                anchor.info(b"garbage")


def mine_header(merkle_root: bytes, time_: int = 1_800_000_000) -> tuple[bytes, str]:
    """Regtest-difficulty header (bits 0x207fffff) with real, if tiny, proof-of-work."""
    for nonce in range(1 << 16):
        hdr = (b"\x00\x00\x00\x20" + bytes(32) + merkle_root + time_.to_bytes(4, "little")
               + bytes.fromhex("ffff7f20") + nonce.to_bytes(4, "little"))
        h = anchor._sha256d(hdr)
        if int.from_bytes(h, "little") <= 0x7fffff << (8 * (0x20 - 3)):
            return hdr, h[::-1].hex()
    raise AssertionError("no nonce found")


class VerifyBitcoinTest(unittest.TestCase):
    def proof_and_root(self):
        with fake_calendars():
            data, _ = anchor.stamp(H)
            FakeCalendar.ready = True
            data, _ = anchor.upgrade(data)
        msg = next(m for m, a in anchor._load(data).timestamp.all_attestations()
                   if isinstance(a, BitcoinBlockHeaderAttestation))
        return data, msg

    def explorer(self, headers):
        """headers: {explorer_base: (header, hash) or None for offline}"""
        def get(url):
            for base, v in headers.items():
                if url.startswith(base):
                    if v is None:
                        raise OSError("offline")
                    hdr, h = v
                    return h if "/block-height/" in url else hdr.hex()
            raise AssertionError(url)
        return get

    def test_verified(self):
        data, root = self.proof_and_root()
        hdr = mine_header(root)
        with mock.patch.object(anchor, "MAX_TARGET", 2 ** 256):
            res = anchor.verify_bitcoin(data, get=self.explorer({b: hdr for b in anchor.EXPLORERS}))
        self.assertEqual(res, {"verified": True, "height": 870123, "time": 1_800_000_000,
                               "sources": ["blockstream.info", "mempool.space"]})

    def test_rejections(self):
        data, root = self.proof_and_root()
        good, other = mine_header(root), mine_header(root, 1_800_000_001)
        wrong_root = mine_header(bytes(32))
        cases = {
            "low work (real floor)": ({b: good for b in anchor.EXPLORERS}, None),
            "explorers disagree": (dict(zip(anchor.EXPLORERS, [good, other])), 2 ** 256),
            "one explorer offline": (dict(zip(anchor.EXPLORERS, [good, None])), 2 ** 256),
            "proof does not match block": ({b: wrong_root for b in anchor.EXPLORERS}, 2 ** 256),
            "header does not match hash": ({b: (good[0], other[1]) for b in anchor.EXPLORERS}, 2 ** 256),
        }
        for name, (headers, floor) in cases.items():
            with self.subTest(name), mock.patch.object(anchor, "MAX_TARGET", floor or anchor.MAX_TARGET):
                with self.assertRaises(anchor.AnchorError):
                    anchor.verify_bitcoin(data, get=self.explorer(headers))

    def test_pending_proof_cannot_be_verified(self):
        with fake_calendars():
            data, _ = anchor.stamp(H)
        with self.assertRaisesRegex(anchor.AnchorError, "noch keine Bitcoin-Bestätigung"):
            anchor.verify_bitcoin(data, get=lambda u: (_ for _ in ()).throw(AssertionError("network")))


@unittest.skipUnless(os.environ.get("PRIVCHAIN_NETWORK_TESTS"), "set PRIVCHAIN_NETWORK_TESTS=1 (CI does)")
class RealCalendarTest(unittest.TestCase):
    def test_real_calendars(self):
        data, ok = anchor.stamp(hashlib.sha256(os.urandom(32)).hexdigest())
        self.assertGreaterEqual(len(ok), 2, ok)
        info = anchor.info(data)
        self.assertFalse(info["complete"])
        self.assertTrue(set(info["pending_calendars"]) <= set(anchor.CALENDARS))
        anchor.upgrade(data)  # fresh stamp: must not fail, just stay pending

    def test_real_bitcoin_header(self):
        """Both explorers deliver the identical, proof-of-work-valid header of a real block."""
        header, sources = anchor.block_header(840000)  # 2024 halving block
        self.assertEqual(sources, ["blockstream.info", "mempool.space"])
        self.assertEqual(int.from_bytes(header[68:72], "little"), 1713571767)  # its timestamp, 2024-04-20
