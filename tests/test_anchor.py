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


@unittest.skipUnless(os.environ.get("PRIVCHAIN_NETWORK_TESTS"), "set PRIVCHAIN_NETWORK_TESTS=1 (CI does)")
class RealCalendarTest(unittest.TestCase):
    def test_real_calendars(self):
        data, ok = anchor.stamp(hashlib.sha256(os.urandom(32)).hexdigest())
        self.assertGreaterEqual(len(ok), 2, ok)
        info = anchor.info(data)
        self.assertFalse(info["complete"])
        self.assertTrue(set(info["pending_calendars"]) <= set(anchor.CALENDARS))
        anchor.upgrade(data)  # fresh stamp: must not fail, just stay pending
