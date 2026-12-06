"""1.13 (P-TEST): reproduction tests for audit group 2 points not already covered directly elsewhere.

Point → test (✓ = here, else the 1.13 test that already reproduces it):
  1 sync quadratic ............... test_perf_113.test_sync_replays_chain_once_per_batch_not_per_block
  2 reads re-validate the chain .. test_api_113.test_status_uses_caches_and_validate_full_on_demand,
                                   ✓ test_notary_and_export_reuse_cached_validation
  3 cheap checks first ........... test_perf_113.test_forged_block_fails_before_tx_signatures
  4 own stop event per run ....... test_net_113.test_fast_off_on_leaves_exactly_one_sync_loop
  5 start/stop under a lock ...... test_net_113.test_fast_off_on_leaves_exactly_one_sync_loop (6 parallel starts)
  6 node.json lock app <-> CLI ... test_net_113.FileLockTest
  7 network off after failed join  test_net_113.test_failed_join_switches_network_off_again
  8 genesis compare survives reload test_net_113.test_pending_survives_reload_until_confirmed, test_api_113 join gate
  9 join/cancel only while pending test_net_113.test_cancel_only_while_pending, test_api_113 join gate
 10 backup contains tor/hs ....... test_net_113.test_backup_copies_onion_keys_only
 11 restore restores everything .. test_backup_113.test_round_trip_and_repeated_restore
 12 repeated restore ............. test_backup_113.test_round_trip_and_repeated_restore, test_cli_113.test_restore_twice_real
 13 restore in the app ........... test_api_113.test_restore_confirmations_and_network_off, E2E (tools/e2e/run.js)
 14 token keys only after valid input test_input_113.test_rejected_input_creates_no_keys
 15 cert export names unique ..... test_input_113.test_export_issued_unique_and_safe
 16 cert list distinguishable .... test_input_113.test_same_day_list_ordered_by_tx
 17 whitespace-only input ........ test_api_113.test_whitespace_and_field_limits, test_input_113 (token name)
 18 details length UI == server .. test_ui_113.test_cert_maxlength_matches_server, test_input_113.test_details_limit_for_ui
 19 uppercase addresses .......... test_input_113.AddressTest, test_api_113.test_address_accepts_uppercase
 20 notarize "bereits notarisiert"  test_api_113/test_input_113/test_cli_113, ✓ test_double_click_notarizes_once
 21 Unicode names in PDF ......... test_pdf_113 (report level), ✓ test_unicode_holder_reaches_the_pdf (app flow)
 22 CLI clean errors ............. test_cli_113.test_missing_files_exit_1_without_traceback (+ next three)
 23 cert issue / revoke CLI ...... test_cli_113.test_cert_issue_revoke_round_trip
 24 wallet words show ............ test_cli_113.test_wallet_words_show_needs_both_passwords
 25 backup default in data folder  test_cli_113.test_backup_default_lands_in_data_dir
 26 exit codes documented ........ test_cli_113.test_exit_codes_in_help
 27 no overdraw after page change  test_ui_113.test_route_token_guards_page_renders, E2E (ui_113.js via run.js)
 28 show all errors .............. test_ui_113 fetch/listener checks, E2E (ui_113.js + server-down step in run.js)
"""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from privchain import crypto, node
from privchain.chain import Blockchain
from privchain.explorer import Api, WriteApi
from tests.helpers import FAST_KDF

PW = {"node_password": "nodepass1", "wallet_password": "walletpass1"}
SHA = "ab" * 32


class ReproTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)  # registered first: runs last, after everything is closed
        self.home = Path(tmp.name)
        kdf = mock.patch.object(crypto, "DEFAULT_KDF", FAST_KDF)
        kdf.start()
        self.addCleanup(kdf.stop)
        self.dd = node.DataDir(self.home / "data")
        self.w = WriteApi(self.dd, self.home / "backups", export_dir=self.home / "out")
        self.api = Api(self.dd)
        self.api.write = self.w
        self.assertEqual(self.post("/api/init", PW)[0], 200)

    def post(self, path, body=None):
        return self.w.handle(path, body or {})

    def get(self, path, **query):
        return self.api.handle(path, {k: [v] for k, v in query.items()})

    def test_notary_and_export_reuse_cached_validation(self):  # point 2
        st, r = self.post("/api/notarize", {**PW, "sha256": SHA})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.post("/api/block", PW)[0], 200)
        self.get("/api/validate")  # warm-up: the one full check (1.13 runs it at app start)
        full = []
        real = Blockchain.validate_chain

        def counting(chain, *a, **kw):
            if kw.get("full", a[1] if len(a) > 1 else True):
                full.append(1)
            return real(chain, *a, **kw)
        with mock.patch.object(Blockchain, "validate_chain", counting):
            for _ in range(3):
                st, r = self.get("/api/notary/" + SHA)
                self.assertEqual(st, 200, r)
                self.assertTrue(r["chain_valid"])
            st, r = self.post("/api/export", {"sha256": SHA})
            self.assertEqual(st, 200, r)
        self.assertEqual(full, [])  # 1.12: one whole-chain validation per request

    def test_double_click_notarizes_once(self):  # point 20: two requests at once (double click, second tab)
        go, results = threading.Barrier(2), []

        def click():
            go.wait()
            results.append(self.post("/api/notarize", {**PW, "sha256": SHA}))
        ts = [threading.Thread(target=click) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(30)
        self.assertEqual(sorted(st for st, _ in results), [200, 409], results)
        self.assertEqual(len(self.get("/api/notary/" + SHA)[1]["records"]), 1)

    def test_unicode_holder_reaches_the_pdf(self):  # point 21, through the app endpoint
        holder = "Łukasz Öztürk Жуков"
        st, r = self.post("/api/cert/issue", {**PW, "issuer_name": "Schule", "title": "Kurs", "holder": holder})
        self.assertEqual(st, 200, r)
        self.assertEqual(r["doc"]["content"]["holder"], holder)
        pdf = next(Path(p) for p in r["paths"] if p.endswith(".pdf")).read_bytes()
        self.assertIn(b"/FontFile2", pdf)  # embedded Unicode font, 1.12: Helvetica/WinAnsi with "?"
        self.assertIn(b"/ToUnicode", pdf)


if __name__ == "__main__":
    unittest.main()
