// PrivChain 1.13 E2E runner (P-TEST): real flows in Chromium against the real app-mode API (tools/e2e/serve.py).
//   node tools/e2e/run.js            screenshots go to $PRIVCHAIN_E2E_OUT (default: <tmp>/privchain-e2e-113)
// No Tor, no network: fresh chain in a temp folder. Waits are on page states and responses, never on the clock
// (the overdraw scenario in ui_113.js delays one response on purpose).
"use strict";
const assert = require("assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const { chromium } = require("playwright");

const NODE_PW = "e2e-node-pw-1", WALLET_PW = "e2e-wallet-pw-1";
const HOLDER = "Łukasz Öztürk Жуков";
const out = process.env.PRIVCHAIN_E2E_OUT || path.join(os.tmpdir(), "privchain-e2e-113");

function startServer(home) {
  const py = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  const proc = spawn(py, ["-u", path.join(__dirname, "serve.py"), home], { stdio: ["ignore", "pipe", "inherit"] });
  const url = new Promise((ok, fail) => {
    let buf = "";
    proc.stdout.on("data", (d) => { buf += d; const m = buf.match(/URL (\S+)/); if (m) ok(m[1]); });
    proc.on("exit", (c) => fail(new Error("serve.py beendet (" + c + ")")));
  });
  return { proc, url };
}

async function main() {
  fs.mkdirSync(out, { recursive: true });
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "privchain-e2e-"));
  const server = startServer(home);
  const browser = await chromium.launch();
  const results = [], pageErrors = [];
  try {
    const appUrl = await server.url, base = appUrl.replace(/\?.*$/, "");
    const ctx = await browser.newContext({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 1 });
    const open = async (hash = "#/") => {
      const p = await ctx.newPage();
      p.on("pageerror", (e) => pageErrors.push(e.message));
      await p.goto(appUrl + hash);
      return p;
    };
    const shot = (p, name) => p.screenshot({ path: path.join(out, name + ".png"), fullPage: true });
    const step = async (name, fn) => {
      try { await fn(); } catch (e) { // failure artifact: every open tab as it looked
        await Promise.all(ctx.pages().map((p, i) => p.screenshot({ path: path.join(out, `FEHLER-${results.length + 1}-${i}.png`), fullPage: true }).catch(() => {})));
        throw e;
      }
      results.push(name); console.log("ok  " + name);
    };
    const page = await open();
    const go = async (hash, heading) => {
      await page.evaluate((h) => { location.hash = h; }, hash);
      await page.getByRole("heading", { level: 1, name: heading }).waitFor();
    };
    const newBlock = async () => {
      await go("#/new-block", "Block erzeugen");
      await page.locator("main [name=node_password]").fill(NODE_PW);
      await page.locator("main form").getByRole("button", { name: "Block erzeugen" }).click();
      await page.getByText("erstellt.").waitFor();
    };

    await step("setup: chain, node key and wallet created in the browser", async () => {
      await page.getByText("PrivChain einrichten").first().waitFor();
      await page.fill("[name=node_password]", NODE_PW); await page.fill("[name=node_password2]", NODE_PW);
      await page.fill("[name=wallet_password]", WALLET_PW); await page.fill("[name=wallet_password2]", WALLET_PW);
      await page.getByRole("button", { name: "Blockchain erstellen" }).click();
      await page.getByLabel("Ich habe alle 24 Wörter aufgeschrieben.").check({ timeout: 30000 });
      await page.getByRole("button", { name: "Weiter" }).click();
      await page.getByRole("button", { name: "Nein" }).click(); // no automatic update check
      await page.getByRole("heading", { level: 1, name: "Übersicht" }).waitFor({ timeout: 30000 });
      await shot(page, "01-dashboard");
    });

    await step("token: create E2E and mine it into a block", async () => {
      await go("#/tokens", "Wallet");
      await page.getByText("Neuen Token erstellen").click();
      const f = page.locator("details form");
      await f.locator("[name=symbol]").fill("e2e");
      await f.locator("[name=name]").fill("  E2E-Punkte  ");
      await f.locator("[name=supply]").fill("1000");
      await f.locator("[name=wallet_password]").fill(WALLET_PW);
      await f.getByRole("button", { name: "Token erstellen" }).click();
      await page.getByText("Token E2E kommt in den nächsten Block.").waitFor();
      await newBlock();
      await go("#/tokens", "Wallet");
      await page.getByRole("cell", { name: "E2E-Punkte", exact: true }).waitFor(); // name stored trimmed
      await shot(page, "02-token");
    });

    await step("notarize: same file from a second tab → 'bereits notarisiert' with link and 'Trotzdem'", async () => {
      const file = { name: "vertrag.txt", mimeType: "text/plain", buffer: Buffer.from("E2E Vertrag 1.13\n") };
      const tabs = [page, await open("#/files")];
      await go("#/files", "Dateien");
      for (const t of tabs) {
        await t.locator("#file").setInputFiles(file);
        await t.getByText("nicht notarisiert", { exact: false }).waitFor();
      }
      const submit = async (t) => {
        await t.locator(".result [name=wallet_password]").fill(WALLET_PW);
        await t.getByRole("button", { name: "Fingerabdruck notarisieren" }).click();
      };
      await submit(tabs[0]);
      await tabs[0].getByText("kommt in den nächsten Block").first().waitFor();
      await submit(tabs[1]);
      const warn = tabs[1].locator(".msg.warn", { hasText: "Diese Datei ist bereits notarisiert" });
      await warn.waitFor();
      assert.ok(await warn.locator('a[href^="#/tx/"]').count(), "link to the existing transaction");
      await warn.getByRole("button", { name: "Trotzdem erneut notarisieren" }).waitFor();
      await shot(tabs[1], "03-bereits-notarisiert");
      await tabs[1].close();
    });

    await step("cert: Unicode holder issued, PDF embeds the font and keeps the name", async () => {
      await go("#/certs", "Zertifikate");
      const f = page.locator("form", { has: page.locator("[name=holder]") });
      await f.locator("[name=issuer_name]").fill("Volkshochschule");
      await f.locator("[name=title]").fill("Erste-Hilfe-Kurs");
      await f.locator("[name=holder]").fill(HOLDER);
      await f.locator("[name=wallet_password]").fill(WALLET_PW);
      const res = page.waitForResponse((r) => r.url().endsWith("/api/cert/issue"));
      await f.getByRole("button", { name: "Zertifikat ausstellen" }).click();
      const r = await (await res).json();
      await page.getByText("Ausgestellt. Gib dem Empfänger beide Dateien").waitFor();
      const pdfPath = r.paths.find((p) => p.endsWith(".pdf"));
      const pdf = fs.readFileSync(pdfPath);
      fs.copyFileSync(pdfPath, path.join(out, "04-zertifikat.pdf"));
      assert.ok(pdf.subarray(0, 5).toString() === "%PDF-" && pdf.includes("/FontFile2") && pdf.includes("/ToUnicode"), "embedded font");
      // ToUnicode maps glyphs back to the code points: Ł (0141), ğ… ü (00FC), Ж (0416)
      const text = pdf.toString("latin1").toUpperCase();
      for (const cp of ["0141", "00FC", "0416", "0443"]) assert.ok(text.includes("<" + cp + ">"), "ToUnicode lacks U+" + cp);
      const doc = JSON.parse(fs.readFileSync(r.paths.find((p) => p.endsWith(".json")), "utf-8"));
      assert.strictEqual(doc.content.holder, HOLDER);
      await shot(page, "04-zertifikat");
    });

    await step("dashboard: 'Vollständig prüfen' runs the full check", async () => {
      await newBlock();
      await go("#/", "Übersicht");
      const full = page.waitForResponse((r) => r.url().includes("/api/validate?full=1") && r.status() === 200);
      await page.getByRole("button", { name: "Vollständig prüfen" }).click();
      const v = await (await full).json();
      assert.ok(v.ok && v.cached === false && v.blocks_checked === 3, JSON.stringify(v));
      await page.getByText("Alle 3 Blöcke und die Datenbank geprüft.").waitFor();
      await page.getByText("Zuletzt vollständig geprüft:").waitFor();
      await shot(page, "05-vollstaendig-geprueft");
    });

    await step("backup, then restore it (cancel once, then confirm; same chain)", async () => {
      await go("#/settings", "Einstellungen");
      await page.getByRole("button", { name: "Backup erstellen" }).click();
      const saved = await page.getByText("Backup gespeichert in ").textContent();
      const bk = saved.replace(/^.*Backup gespeichert in /, "").trim();
      await newBlock(); // after the backup: the restore must bring the chain back to 3 blocks
      await go("#/settings", "Einstellungen");
      const sec = page.locator('section[aria-labelledby="restore-h"]');
      await sec.locator("[name=path]").fill(bk);
      await sec.getByRole("button", { name: "Backup prüfen" }).click();
      await sec.getByText("Backup geprüft. Details stehen unten.").waitFor();
      assert.ok(await sec.locator(".result").getByText("ja", { exact: true }).count(), "same chain");
      await shot(page, "06-restore-check");
      await sec.getByRole("button", { name: "Wiederherstellen …" }).click();
      await sec.getByRole("button", { name: "Abbrechen" }).click();
      await sec.getByRole("button", { name: "Wiederherstellen …" }).click();
      await sec.getByText("umbenannt (nicht gelöscht)", { exact: false }).waitFor();
      await sec.getByRole("button", { name: "Ja, wiederherstellen" }).click();
      await sec.getByText("Wiederhergestellt: 3 Blöcke.", { exact: false }).waitFor();
      await shot(page, "07-restore-done");
      await go("#/", "Übersicht");
      await page.getByText("Alle 3 Blöcke und die Datenbank geprüft.").waitFor();
    });

    await step("overdraw + error scenarios (ui_113.js)", async () => {
      const c2 = await browser.newContext({ viewport: { width: 1200, height: 900 }, deviceScaleFactor: 1 });
      try { (await require("./ui_113").run(await c2.newPage(), base)).forEach((n) => console.log("    " + n)); }
      finally { await c2.close(); }
    });

    await step("server down: the page says so in German", async () => {
      await go("#/", "Übersicht");
      server.proc.kill();
      await new Promise((r) => server.proc.once("exit", r));
      await page.evaluate(() => { location.hash = "#/blocks/2"; });
      await page.getByText("Keine Verbindung zur App. Läuft PrivChain noch?").first().waitFor();
      await shot(page, "08-server-weg");
    });

    assert.deepStrictEqual(pageErrors, [], "uncaught page errors: " + pageErrors.join(" | "));
    console.log(`E2E 1.13: ${results.length} Schritte ok, Screenshots in ${out}`);
  } finally {
    await browser.close();
    server.proc.kill();
    fs.rmSync(home, { recursive: true, force: true });
  }
}

main().catch((e) => { console.error("FEHLER", e); process.exitCode = 1; });
