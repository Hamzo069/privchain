"""1.13 UI (P-UI): static checks on app.js / index.html. The browser scenarios live in tools/e2e/ui_113.js."""
import re
import unittest
from pathlib import Path

from privchain import certs

STATIC = Path(certs.__file__).parent / "static"
JS = (STATIC / "app.js").read_text(encoding="utf-8")
HTML = (STATIC / "index.html").read_text(encoding="utf-8")


def block_after(src: str, start: int) -> str:
    """Text of the {...} block that opens at or after `start` (skips string literals and comments)."""
    i, depth, quote = src.index("{", start), 0, None
    begin = i
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif src.startswith("//", i):
            i = src.index("\n", i)
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[begin:i + 1]
        i += 1
    raise AssertionError("unbalanced braces")


class TestUi113(unittest.TestCase):
    def test_cert_maxlength_matches_server(self):
        m = re.search(r"const CERT_MAX = \{([^}]*)\}", JS)
        self.assertIsNotNone(m, "CERT_MAX missing in app.js")
        ui = {k: int(v) for k, v in re.findall(r"(\w+): (\d+)", m.group(1))}
        self.assertEqual(ui, {k: certs.FIELDS[k] for k in ("issuer_name", "title", "holder", "details")})
        for k in ui:
            self.assertRegex(JS, r'name: "%s"[^}]*max: CERT_MAX\.%s\b' % (k, k))
        self.assertIn("input.maxLength = x.max", JS)

    def test_whitespace_only_rejected(self):
        self.assertIn("!i.value.trim()", JS)
        self.assertIn("nicht nur aus Leerzeichen", JS)

    def test_every_async_listener_has_try(self):
        found = 0
        for m in re.finditer(r"addEventListener\(\"\w+\", async \([^)]*\) => ", JS):
            found += 1
            body = block_after(JS, m.end())
            self.assertIn("try", body, JS[m.start():m.start() + 120])
        self.assertGreater(found, 10)

    def test_fetch_wrapper_handles_non_json_and_network_errors(self):
        self.assertEqual(JS.count("fetch("), 1, "all requests must go through call()")
        self.assertNotIn(".json()", JS)
        body = block_after(JS, JS.index("async function call("))
        self.assertIn("JSON.parse(await r.text())", body)
        self.assertIn("Server antwortet nicht wie erwartet", body)
        self.assertIn("Keine Verbindung zur App", body)
        self.assertIn('addEventListener("unhandledrejection"', JS)
        self.assertRegex(HTML, r'<div id="alert"[^>]*role="alert"')

    def test_silent_catches_are_commented(self):
        for line in JS.splitlines():
            if re.search(r"catch \{ *\}|catch\(\(\) => \{\}\)", line):
                self.assertIn("//", line, line.strip())

    def test_route_token_guards_page_renders(self):
        self.assertIn("let routeSeq = 0;", JS)
        self.assertIn("const seq = ++routeSeq;", block_after(JS, JS.index("async function route(")))
        # the only direct writes: paint() itself and the once-only recovery words page
        self.assertEqual(len(re.findall(r"\bview\.replaceChildren\(", JS)), 2)
        self.assertNotRegex(JS, r"\bview\.append\(")
        route = block_after(JS, JS.index("async function route("))
        self.assertGreaterEqual(route.count("if (seq !== routeSeq) return;"), 3)

    def test_join_restore_integrity_notarize_wired(self):
        for s in ('st.join_pending', '"join/confirm"', '"join/cancel"', '"restore/check"', 'post("restore", { path, confirm: true, confirm_other_chain: !r.same_chain',
                  'r.creator && r.has_onion', 'before-restore', 'Zweite Bestätigung', 'api("validate?full=1")', "Vollständig prüfen",
                  "full_checked_at", "e.body.existing", "Trotzdem erneut notarisieren", "again }", 'to: v.to.trim().toLowerCase()'):
            self.assertIn(s, JS)

    def test_strict_csp_no_inline_code(self):
        self.assertNotRegex(HTML, r"(?i)\son\w+\s*=")
        self.assertNotRegex(HTML, r"(?i)<style|\sstyle\s*=")
        self.assertEqual(re.findall(r"<script[^>]*>", HTML), ['<script src="/app.js">'])
        self.assertNotRegex(HTML + JS, r"https?://(?!www\.w3\.org/2000/svg)")
        self.assertNotIn(".innerHTML", JS)
        self.assertNotRegex(JS, r'setAttribute\("(on\w+|style)"|\.style\.|[{,] *style:')


if __name__ == "__main__":
    unittest.main()
