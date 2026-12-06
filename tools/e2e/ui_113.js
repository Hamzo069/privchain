// PrivChain 1.13 UI scenarios (P-UI): no overdraw after a page change, every error reaches the page.
// As a module: `await require("./ui_113").run(page, baseUrl)` (P-TEST runner). Standalone:
//   node tools/e2e/ui_113.js [http://127.0.0.1:PORT/]
// Without a URL it creates a throwaway chain and starts the read-only explorer itself (python -m privchain).
"use strict";
const assert = require("assert");
const path = require("path");
const os = require("os");
const fs = require("fs");
const { spawn, spawnSync } = require("child_process");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const h1 = (page) => page.locator("main#view h1").first().textContent();

async function run(page, base) {
  const pageErrors = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  const results = [];
  const step = async (name, fn) => { await fn(); results.push(name); await page.unrouteAll({ behavior: "ignoreErrors" }); };

  await step("overdraw: slow block page does not paint over the dashboard", async () => {
    await page.route("**/api/block/0", async (route) => { await sleep(1500); await route.continue(); });
    await page.goto(base + "#/block/0");
    await sleep(150);
    await page.evaluate(() => { location.hash = "#/"; });
    await page.waitForFunction(() => document.querySelector("main#view h1")?.textContent === "Übersicht");
    await sleep(2000); // the delayed block response has arrived by now
    assert.strictEqual(await h1(page), "Übersicht");
    assert.strictEqual(await page.locator("main#view h1:has-text('Genesis-Block')").count(), 0);
    assert.strictEqual(await page.title(), "Übersicht – PrivChain");
  });

  await step("error: non-JSON server answer shows a German message", async () => {
    await page.route("**/api/blocks?**", (route) => route.fulfill({ status: 502, contentType: "text/html", body: "<h1>Bad Gateway</h1>" }));
    await page.goto(base + "#/blocks/5");
    await page.getByText("Server antwortet nicht wie erwartet (HTTP 502).").waitFor();
  });

  await step("error: lost connection shows a German message", async () => {
    await page.route("**/api/tx/**", (route) => route.abort());
    await page.goto(base + "#/tx/" + "0".repeat(64));
    await page.getByText("Keine Verbindung zur App. Läuft PrivChain noch?").waitFor();
  });

  await step("error: an uncaught rejection lands in the #alert region", async () => {
    await page.goto(base + "#/");
    await page.evaluate(() => { Promise.reject(new Error("Testfehler 113")); });
    await page.locator("#alert[role=alert]:has-text('Testfehler 113')").waitFor();
    await page.locator("#alert button").click();
    assert.ok(await page.locator("#alert").isHidden());
  });

  await step("join pending (app mode, mocked status): only the confirm page, no navigation", async () => {
    await page.route("**/api/dev/status", (route) => route.fulfill({ json: { dev_mode: false, wallet: false, node: false } }));
    await page.route("**/api/status", async (route) => {
      const real = await (await route.fetch()).json();
      await route.fulfill({ json: { ...real, join_pending: real.genesis_hash || "ab".repeat(32) } });
    });
    await page.goto(base + "?app=e2e-test#/certs");
    await page.waitForFunction(() => document.querySelector("main#view h1")?.textContent === "Genesis-Hash vergleichen");
    assert.ok(await page.locator("body.setup").count());
    await page.getByRole("button", { name: "Stimmt nicht, abbrechen" }).waitFor();
    await page.getByRole("button", { name: "Genesis-Hash stimmt, bestätigen" }).waitFor();
    await page.evaluate(() => sessionStorage.clear());
  });

  assert.deepStrictEqual(pageErrors, [], "uncaught page errors: " + pageErrors.join(" | "));
  return results;
}

async function startExplorer() {
  const root = path.resolve(__dirname, "..", ".."), py = process.env.PYTHON || "python3";
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "privchain-ui113-"));
  const env = { ...process.env, PRIVCHAIN_NODE_PASSWORD: "e2e-node-pw", PRIVCHAIN_WALLET_PASSWORD: "e2e-wallet-pw" };
  const init = spawnSync(py, ["-m", "privchain", "--data-dir", dir, "init"], { cwd: root, env, encoding: "utf-8" });
  if (init.status !== 0) throw new Error("privchain init fehlgeschlagen: " + init.stderr);
  const proc = spawn(py, ["-u", "-m", "privchain", "--data-dir", dir, "explorer", "--port", "0"], { cwd: root, env });
  const url = await new Promise((ok, fail) => {
    let out = "";
    proc.stdout.on("data", (d) => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\//); if (m) ok(m[0]); });
    proc.on("exit", (c) => fail(new Error("Explorer beendet (" + c + ")")));
    setTimeout(() => fail(new Error("Explorer startet nicht")), 30000);
  });
  return { url, stop: () => { proc.kill(); fs.rmSync(dir, { recursive: true, force: true }); } };
}

if (require.main === module) {
  (async () => {
    const { chromium } = require("playwright");
    const server = process.argv[2] ? { url: process.argv[2], stop: () => {} } : await startExplorer();
    const browser = await chromium.launch();
    try {
      const done = await run(await browser.newPage(), server.url);
      done.forEach((n) => console.log("ok  " + n));
    } finally { await browser.close(); server.stop(); }
  })().catch((e) => { console.error("FEHLER", e); process.exitCode = 1; });
}

module.exports = { run };
