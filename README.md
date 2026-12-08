# PrivChain

A private, local-first blockchain for learning and development. It runs on your own PC, with no cryptocurrency,
telemetry or cloud services. It only goes online when you explicitly allow it, or when an external app using your
API key requests a Bitcoin anchor (see [Security and privacy](#security-and-privacy)). Changes per version:
[CHANGELOG.md](CHANGELOG.md) (in German).

> **Learning project, not audited.** Do not use it for anything of real value. See
> [Security and privacy](#security-and-privacy) for what it protects and what it does not.

![PrivChain dashboard: check status, pending transactions and the latest blocks](docs/screenshot.png)

**The app's user interface is in German.** Button and menu names below are quoted as they appear in the app, with
an English explanation where it helps.

**What PrivChain does:**

- **Basics:** genesis block, blocks, signed transactions, Merkle trees, hash chaining
- **Proof-of-authority consensus:** the local node key (the authority) signs every block, no energy-hungry proof of work
- **Validation:** checks the whole blockchain and detects any tampering (including a `tamper-demo`)
- **Wallets:** encrypted (Argon2id + AES-256-GCM), a new one-time address per transaction
- **Encrypted content:** transaction content can optionally be encrypted with a passphrase
- **Storage:** SQLite with migrations, backup, verified restore (also in the app) and integrity checks
- **Web explorer:** local and read-only (dashboard, block and transaction views)
- **File notarization:** store a file's fingerprint (SHA-256) and later check that the file is unchanged
- **Bitcoin anchoring (OpenTimestamps, optional):** makes the point in time provable to third parties as well
- **Own Bitcoin check:** block headers from two independent explorers, proof of work and Merkle root are checked locally
- **Proof as PDF:** one-page report with fingerprint, notarization, Bitcoin block and verification instructions
- **Recovery words (BIP-39, 24 words):** keys can be restored without the wallet file
- **Automatic backup:** daily, to a folder of your choice (e.g. a USB stick); the latest 10 are kept
- **Network over Tor:** others join your blockchain, receive your blocks and send you transactions
- **Certificates:** signed, verifiable and revocable attestations; the blockchain stores only a fingerprint
- **Own tokens (learning currency):** create, receive, send, balances; the blockchain prevents overdrafts and double spends
- **External apps:** programs on the same PC issue certificates and notarize files with an API key

**Not implemented yet** (on purpose, see [Roadmap](#roadmap)): multiple block producers (authorities),
smart contracts, a plugin loader, zero-knowledge proofs.

---

## Desktop app (Windows)

The easiest way, without Python or PowerShell:

1. Download `PrivChain-Setup-<version>.exe` from **Releases** on GitHub.
2. Double-click it. On first run Windows may show "Windows protected your PC", because the app has no paid
   Microsoft code-signing certificate. Then choose **More info → Run anyway**.
3. Installation needs no administrator rights. Afterwards start the app from the "PrivChain" desktop shortcut.
4. On first start you set two passwords. After that you do everything in the window: transactions, blocks,
   decryption, backup, settings.

**Blockchain check:** On start the app fully checks all blocks and the database once. After that the dashboard shows
the stored result and only checks new blocks; next to it is "Zuletzt vollständig geprüft: …" (last full check).
**Vollständig prüfen** (full check) on the dashboard checks every block and the whole database right away, like
`privchain validate`.

**Where is the data?** In `%LOCALAPPDATA%\PrivChain\data`, backups in `%LOCALAPPDATA%\PrivChain\backups`.
Updates and uninstalling leave these folders alone.

**Taking over an existing blockchain from the PowerShell setup:** *before* setting up the app (close the app once),
in PowerShell:
```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\PrivChain\data"
Copy-Item "C:\path\to\privchain-data\*" "$env:LOCALAPPDATA\PrivChain\data\"
```

### Automatic updates
- On first start the app asks whether it may check GitHub for updates. Without your consent there is **no** automatic
  connection. The "Jetzt nach Updates suchen" (check for updates now) button in the settings asks GitHub even without
  consent, but only when you click it.
- If there is a new version, the app shows a notice. It installs only after you click.
- Every update is signed with an Ed25519 key. The app only installs files whose signature matches the built-in
  public key, and only newer versions.
- What GitHub sees: your IP address and the user agent `privchain-updater`, by which GitHub recognizes PrivChain.
  Nothing else is sent.
- **With a network, update the creator first** (from 1.12): see [Updating to 1.12](#updating-to-112-order).

### Publishing a new version (for developers)
Once:
1. Run `python tools/make_update_key.py` on your PC. Store the private key as the GitHub secret
   `UPDATE_SIGNING_KEY` (Repository → Settings → Secrets and variables → Actions) and also in your password
   manager. **If it is lost, installed apps no longer get automatic updates.** Put the public key into
   `UPDATE_PUBKEY` in `privchain/updater.py` and commit it. The private key is only used in a separate signing job
   that signs the finished installer.
2. Turn on two-factor sign-in for the GitHub account. Whoever takes over the account can sign updates.

Per release: bump the version in `pyproject.toml` **and** `privchain/__init__.py` (e.g. 1.1.0 → 1.2.0) and push to
`main`. If there is no release for that version yet, GitHub Actions tests automatically, builds `PrivChain.exe`,
creates the installer, signs it and publishes the release with the tag `v<version>`. Pushes without a version change
do not trigger a release. Manually: Actions → release → "Run workflow".

## Requirements

- Windows 11 (or Linux/macOS)
- Python **3.11 or newer** (`py --version` in PowerShell). Download from python.org; tick "Add to PATH" during setup.
- Dependencies (installed automatically): [`cryptography`](https://cryptography.io) ≥ 44 (OpenSSL-based),
  `opentimestamps` (Bitcoin anchoring), `mnemonic` (recovery words). For the desktop app from source also
  `pywebview`. The network needs `tor` (already included in the Windows installer; on Linux the system package
  `tor`). Details: [docs/SECURITY.md](docs/SECURITY.md#dependency-audit).
- Bundled (third-party file): `privchain/static/jsQR.js` (QR code scanner in the browser, jsQR 1.4.0 by cozmo,
  Apache-2.0, license text in `privchain/static/jsQR.LICENSE.txt`).
- Bundled (third-party files): `privchain/fonts/DejaVuSans.ttf` and `DejaVuSans-Bold.ttf` (font for the PDFs,
  DejaVu Fonts 2.37, Bitstream Vera license with DejaVu changes, license text in
  `privchain/fonts/LICENSE-DejaVu.txt`). Only the characters needed are embedded in each PDF.

## Installation (Windows PowerShell)

```powershell
cd C:\path\to\privchain
py -m venv .venv
.\.venv\Scripts\Activate.ps1      # on error: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -e .
```

The virtual environment `.venv` keeps everything in the project folder; your system Python stays unchanged.
To uninstall, delete the folder.

## Start in 5 commands

```powershell
privchain init                                   # keys + genesis block (asks for 2 passwords)
privchain tx add --text "My first transaction"   # sign, put into the mempool
privchain block create                           # create a block (node password)
privchain validate                               # check the whole blockchain
privchain explorer                               # open http://127.0.0.1:8765/ in the browser
```

`python -m privchain` always works instead of `privchain`.

## Usage

| Command | Purpose |
|---|---|
| `privchain init` | Create the data directory: node key, wallet, genesis block |
| `privchain status` | Height, number of transactions, genesis, last block, DB info, network (on/off, number of peers, onion address published or not) |
| `privchain tx add --text "…"` / `--file file.txt` | Create a data transaction (new one-time address) |
| `privchain tx add --text "…" --encrypt` | Encrypt the content with a passphrase |
| `privchain tx add --text "…" --from-address pc1…` | Deliberately reuse an existing address |
| `privchain tx show <id> [--decrypt]` | Show a transaction, decrypt if needed |
| `privchain notarize <file> [--again]` | Store a file's fingerprint with a random salt as a transaction (no name, no size). Prints the salt. Refuses if the file is already notarized, unless `--again` is given. |
| `privchain anchor <file>` | Anchor the fingerprint in Bitcoin via OpenTimestamps (**network**, direct, only on command). Refused while the network is switched on. |
| `privchain anchor-update` | Fetch finished Bitcoin proofs (**network**, direct, one by one with pauses). Refused while the network is switched on: then update in the app (over Tor). Proofs are stored in `privchain-data/ots/`. |
| `privchain verify <file> [--salt <hex>]` | Check whether/when the file was notarized and is unchanged (exit 0 = yes, 3 = no). `--salt` from the proof is only needed for notarizations from another node. |
| `privchain block create` | Put pending transactions into a new block |
| `privchain block show <height\|hash>` | Block as JSON |
| `privchain validate` | Fully check blockchain + database (exit code 0 = valid, 2 = invalid) |
| `privchain tamper-demo` | Tampers with a **copy** of the blockchain and shows the detection |
| `privchain backup [target]` | Back up blockchain, encrypted wallets, node.json, proofs, certificates and onion keys ([exactly what](#backup-and-restore)). Without a target: `<data-dir>/backups/privchain-backup-YYYYMMDD-HHMMSS`. Then copy it to a USB stick or similar. |
| `privchain restore <folder> [--yes] [--onion\|--no-onion] [--other-chain]` | Check a backup, show it, restore after confirmation ([procedure](#backup-and-restore)). `--yes` without asking, `--onion`/`--no-onion` take over the onion address or not, `--other-chain` allows a backup of another blockchain without the second confirmation. |
| `privchain cert issue --issuer … --title … --holder … [--details …] [--out folder]` | Issue a certificate. Writes `.json` and `.pdf` for the holder (default: current folder). Then `privchain block create`. |
| `privchain cert revoke <tx>` | Revoke your own certificate. Then `privchain block create`. |
| `privchain cert verify <file>.json` | Verify a certificate (exit 0 valid, 3 unknown, 4 revoked) |
| `privchain wallet list` / `new-address` / `change-password [--node]` | Wallet management |
| `privchain wallet words show` | Show the recovery words (wallet password; for the creator also the node password) |
| `privchain explorer [--port 8765]` | Web explorer, only on 127.0.0.1, read-only |
| `privchain-app` | Start the desktop app from source (`pip install -e ".[app]"`) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error: input, file, network, database, wrong password, declined confirmation. The message follows `Fehler:` on stderr. |
| 2 | Wrong usage (command or options), and for `validate`/`verify`: blockchain **invalid** (kept this way for compatibility with existing scripts) |
| 3 | Not found: `verify` file not notarized, `cert verify` certificate unknown |
| 4 | `cert verify`: certificate revoked |
| 70 | Internal error. With `PRIVCHAIN_DEBUG=1` the full message is shown. |
| 130 | Interrupted (Ctrl+C) |

`privchain --help` shows this table too.

## Configuration

| Setting | Default | Description |
|---|---|---|
| `--data-dir` / `PRIVCHAIN_DATA` | `.\privchain-data` | Data directory |
| `PRIVCHAIN_NODE_PASSWORD` | – | Node password for scripts (otherwise asked interactively) |
| `PRIVCHAIN_WALLET_PASSWORD` | – | Wallet password for scripts |

The password variables are meant for scripts only: other processes of the same user can read them.
In everyday use, enter the passwords interactively.

Contents of the data directory:

| File | Content | Protection |
|---|---|---|
| `chain.db` | Blockchain (SQLite) | Integrity through hashes and signatures |
| `node.wallet` | Node key (signs blocks) | Argon2id + AES-256-GCM |
| `user.wallet` | Your transaction keys | Argon2id + AES-256-GCM, **addresses encrypted too** |
| `node.json` | Pinned genesis hash, settings, peers (onion addresses **in plain text**) | Detects a completely replaced blockchain. Whoever sees the file sees which nodes you talk to. |
| `ots/` | Bitcoin proofs | Not secret, but needed for verification |
| `notary/` | Salts of your notarizations | Needed so the app can find notarizations from the file alone |
| `certs/` | From 1.12 only title, date and transaction of your certificates (older entries: full copy with names) | Needed for revoking |
| `tor/` | Keys of your `.onion` address | File permissions of the user account |

## Architecture (short)

```
cli.py ──► chain.py (blockchain engine) ──► storage.py (SQLite, replaceable)
  │           │  ├─► block.py   (header, Merkle tree, block hash)
  │           │  ├─► tx.py      (transactions, type registry)
  │           │  ├─► ledger.py  (balances and certificates, recomputed from all blocks)
  │           │  └─► consensus.py (consensus interface, PoA)
  │           └────► crypto.py  (the only module with cryptography)
  ├─► wallet.py (encrypted key store)
  └─► explorer.py + static/ (read-only, localhost only)
```

Other modules:
- `tokens.py`, `certs.py`: send and receive tokens; issue, verify and revoke certificates
- `anchor.py`: optional Bitcoin anchoring via OpenTimestamps
- `report.py`: one-page PDF proof, without extra dependencies
- `app.py`: desktop app, local server plus its own window (pywebview)
- `extapi.py`: interface for external apps, only on 127.0.0.1, protected by an API key
- `updater.py`: signed opt-in updates via GitHub Releases
- `network.py`, `p2p.py`, `tor.py`: network over Tor
- `backup.py`: check and restore backups
- `filelock.py`: lock on `node.json` shared by the app and the CLI
- `ttf.py`: TrueType reader for the embedded PDF font

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Extending:
- **New transaction type:** add a function with `@register_type("name")` in `tx.py` that validates the payload.
- **New consensus:** derive a class with `describe/sign/verify` from `Consensus` and add it to `ENGINES`.
- **Schema change:** append a new SQL string to `MIGRATIONS` (never change existing ones).

## Security and privacy

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): attackers, protection goals, **limits of anonymity**
- [docs/SECURITY.md](docs/SECURITY.md): security architecture, checklist, dependency audit, test concept
- [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md): pinned build dependencies (Tor, Inno Setup, Python packages), bumping pins, code signing

In short: no telemetry, no request logs, **no connection without your explicit consent**.
PrivChain only goes online in these cases:

| What for | Where to | When |
|---|---|---|
| Updates | GitHub (api.github.com, github.com), user agent `privchain-updater` | Automatically only if you agreed on first start; otherwise only on clicking "Jetzt nach Updates suchen" |
| Bitcoin anchoring | Three OpenTimestamps calendars | On clicking "Mit Bitcoin verankern" (anchor with Bitcoin) / "Nachweis aktualisieren" (update proof) / "Alle aktualisieren" (update all), or when an external app sends `POST /ext/v1/notarize` with `"bitcoin": true` using your API key. With the network switched on, over Tor (if Tor is not ready: error message, no direct connection); otherwise directly, and then the calendars see your IP address. |
| Bitcoin check | blockstream.info and mempool.space | Only on clicking "Mit Bitcoin prüfen" (check with Bitcoin) |
| Network | Tor network (peers only as `.onion`) | Only when you switch on **Netzwerk aktivieren** (enable network) |

Private keys are never stored unencrypted on disk and never appear in logs. By default every transaction uses a
new key. **The blockchain is pseudonymous, not anonymous:** plain-text content can be read by anyone who has the
database.

## Development and tests

```powershell
python -m unittest discover -s tests -t . -v
```

About 290 tests, 3 of them network tests against real OpenTimestamps servers, Bitcoin explorers and the Tor
network, which only run in GitHub Actions. They cover: cryptography, wallet (wrong password, tampering, password
change), serialization, Merkle tree (incl. CVE-2012-2459), transaction validation, blockchain, six kinds of
tampering, re-signed forgery, replaced blockchain, backup/restore, migrations, the CLI and the explorer API incl.
security headers, host check and read-only mode, the app's write API (session token, CSRF, wrong passwords), the
API for external apps (`tests/test_extapi.py`) and the updater (signature, downgrade, tampered file). A Playwright
end-to-end test of the app runs with `PRIVCHAIN_E2E=1` (`tests/test_e2e_113.py`).

Notarization: in the app under **Dateien** (files), choose a file or drag it in. The fingerprint is computed in the
app window; the file never leaves the PC. A notarization in your own blockchain proves to you that the file is
unchanged. It does not prove it to third parties, because whoever runs a blockchain alone could build a new
blockchain with back-dated times.

**Bitcoin anchoring:** After clicking "Mit Bitcoin verankern", a value hidden with a random number is sent to three
public OpenTimestamps calendars (not the file, not its fingerprint). After usually 1–12 hours, "Nachweis
aktualisieren" fetches the Bitcoin confirmation. "Nachweis-Datei speichern" (save proof file) stores an `.ots` file
in `Documents\PrivChain Nachweise`. With it and the original, **anyone** can verify the point in time independently,
e.g. on opentimestamps.org. PrivChain can also check the Bitcoin block itself (see next paragraph).

**Mit Bitcoin prüfen** (check with Bitcoin, only on click): PrivChain fetches the block header from blockstream.info
**and** mempool.space, requires identical answers, and checks the block hash, the proof of work (minimum difficulty)
and that the Merkle root matches the proof. The explorers see your IP address and the block number.

**Nachweis speichern (PDF)** (save proof) stores `<file name> - Nachweis.pdf` and, if anchored, `<file name>.ots` in
`Documents\PrivChain Nachweise`. The file name appears only in these local files, nowhere else.

## Automatic backup

**Einstellungen → Automatisches Backup → Zielordner** (settings → automatic backup → target folder), e.g.
`E:\PrivChain-Backups` (the folder must exist). While the app is running, it checks hourly whether the last backup is
older than 24 hours, and then backs up blockchain, encrypted wallets, proofs and `node.json` into a new folder
`privchain-backup-YYYYMMDD-HHMMSS`. The latest 10 are kept; the app deletes older ones. Only folders with exactly
this name pattern are deleted. If the folder cannot be reached (e.g. USB stick not plugged in), the app shows a notice
and retries hourly. A backup is first written as `….partial` and only gets its final name once everything is copied.
A half-finished backup (e.g. stick pulled too early) is removed and never taken for complete.

## Backup and restore

What a backup (automatic, "Backup" button or `privchain backup`) contains:

| File/folder | In the backup? | Meaning |
|---|---|---|
| `chain.db` | ✅ | The blockchain |
| `node.wallet`, `user.wallet` | ✅ (encrypted) | Your keys. Useless without the password, fully usable with it. |
| `node.json` | ✅ | Genesis hash, settings, peers (onion addresses in plain text) |
| `ots/` | ✅ | Bitcoin proofs |
| `notary/` | ✅ | Salts of your notarizations |
| `certs/` | ✅ | Title, date and transaction of your certificates (needed for revoking). **Backups from before 1.12** contain full certificates here, with names, details and salt. Delete old backups you no longer need. |
| `tor/hs` | ✅ (from 1.13) | Keys of your `.onion` address, **unencrypted**. Whoever has the backup can appear under this address. Backups from before 1.13 do not contain it: on a new PC the creator would get a new `.onion` address. |

`privchain backup` without a target writes to `<data-dir>/backups/`. A backup in the data folder does not help if the
PC fails: copy it to a USB stick or another drive.

**Restoring in the app:** **Einstellungen → Aus Backup wiederherstellen** (settings → restore from backup).
1. Enter the full path of the backup folder, e.g. `E:\PrivChain-Backups\privchain-backup-20261201-120000`, and choose
   **Backup prüfen** (check backup). The app checks the database and the blockchain and shows blocks, genesis hash,
   contents, whether it is a creator backup and whether it belongs to your current blockchain. Nothing is changed.
2. Choose **Wiederherstellen …** (restore) and confirm. If the backup belongs to **another blockchain**, the app asks
   a second time.
3. The previous files are not deleted but renamed: `<name>.before-restore-<YYYYMMDD-HHMMSS>`
   (e.g. `chain.db.before-restore-20261206-101500`). This also works several times in a row. If something goes wrong
   while replacing, the old state comes back.
4. Afterwards the **network is off**. Switch it on again under **Netzwerk** when you are ready. The passwords that
   were valid at the time of the backup apply.

**Onion address:** The app only takes over `tor/hs` from a creator backup (with `node.wallet`); there it is
preselected and can be deselected. Never from a participant backup. If the old PC is still running, switch the
network off there: two nodes with the same onion address interfere with each other.

**Command line:** `privchain --data-dir "$env:LOCALAPPDATA\PrivChain\data" restore <backup-folder>` with the app
closed. The procedure is the same: check, show, confirm (`--yes` skips it), second confirmation for another
blockchain (with `--yes` or without a terminal only with `--other-chain`). `--no-onion` does not take over the onion
address, `--onion` requires it (only works with a creator backup).

## Network

Off by default. Switch it on under **Netzwerk → Netzwerk aktivieren (über Tor)** (network → enable network over Tor).
On first start the app takes 1–3 minutes to connect to the Tor network and then shows **your address** (`….onion`).

- **You are the creator** (you created the blockchain): give your `.onion` address to people who should join. Only
  your node produces blocks. Participants' transactions reach you and go into the next block you produce.
- **Joining:** During setup choose "einer bestehenden Blockchain beitreten" (join an existing blockchain) → `.onion`
  address and wallet password. Then the **genesis hash** appears: compare it with the creator, e.g. on the phone.
  If it matches, choose "Genesis-Hash stimmt, bestätigen" (genesis hash matches, confirm). Until then transactions,
  blocks and all other write actions are locked, even after restarting the app. If it does not match → "Stimmt nicht,
  abbrechen" (does not match, cancel). This deletes nothing: the copied blockchain, the wallet and `node.json` are
  renamed to `….rejected-<date>` and the network is switched off. If joining fails, the network is off again
  afterwards if it was off before.
- **As a participant** you have only **one** password (the wallet password, no node password) and get **your own 24
  recovery words** when joining. Write them down! You do not produce blocks: your transactions are sent to the creator
  and only confirmed when **their** PC is running PrivChain with the network on and they produce a block.
- The app fetches new blocks from all listed peers every minute; "Jetzt abgleichen" (sync now) does it immediately.
- **Your own transactions** go to each peer one by one, each after a random pause of 5 to 60 seconds and over its own
  Tor connection. So it can take a while until a transaction reaches the creator.
- **Onion address only for the creator:** participants do not publish their own address. If you want other
  participants to connect to you directly, switch on **"Für andere Teilnehmer erreichbar"** (reachable for other
  participants) under Netzwerk. Switching it off keeps the address; the next time you switch it on it is the same one.
- **Peer list:** the onion addresses of your peers are stored unencrypted in `node.json` and thus in every backup.
- **"Abweichende Kette"** (diverging chain) for a peer means: it has a different block than you at the same height.
  Usually a backup was restored at the creator. The app does not switch by itself; clarify with the creator which
  chain is valid.
- No port forwarding, no server, no costs. Nobody learns the other's IP address.
- Abuse protection: blocks at most 4 MiB, at most 32 simultaneous connections and 60 foreign transactions per minute
  (10 per Tor connection). Pending transactions older than 24 hours expire and must be sent again.

### Updating to 1.12 (order)
1.12 writes transactions in format v2: bound to the blockchain, certificates bound to the issuer key, notarizations
with salt, transfers without a change marker. Participants on 1.8 to 1.11 only keep syncing until the first block
contains a v2 transaction. After that they see "Teilnehmer muss aktualisieren" (participant must update).
1. **Update the creator first.** A creator on 1.11 does not accept v2 transactions. Updated participants'
   transactions would then stay pending.
2. Then ask all participants to update to 1.12. On the Netzwerk page, outdated peers show
   "Teilnehmer muss aktualisieren".
3. Transactions in the old format v1 stay valid, and so do existing blockchains, PDFs and certificate files.

**Trying it with two nodes on one PC** (PowerShell): start a second app with its own data folder:
```powershell
$env:PRIVCHAIN_HOME = "$env:LOCALAPPDATA\PrivChain-Test"; & "$env:LOCALAPPDATA\Programs\PrivChain\PrivChain.exe"
```
In the second window choose "beitreten" (join) and enter the first app's `.onion` address. Without Tor it also works
with the **test address** (`127.0.0.1:…`) shown under Netzwerk.

## Certificates

In the app under **Zertifikate** (certificates):
- **Issuing:** issuer, title, holder, optional details → this creates `Zertifikat <title> <transaction>.json` and
  `.pdf` in `Documents\PrivChain Nachweise` (`<transaction>` = the first 8 characters of the transaction ID). Give
  both to the holder. Then **Block erzeugen** (create block).
- **What the app keeps:** only title, date and transaction (`certs/`). Names, details and salt are stored only in the
  files for the holder. The app cannot recreate the PDF later.
- **Deleting the local copy:** in the list "Von dir ausgestellt" (issued by you). Deletes this transaction's files in
  the "PrivChain Nachweise" folder and shortens entries from before 1.12 ("alte Kopie mit Namen", old copy with names)
  to title, date and transaction. The entry stays in the list and can still be revoked. Copies you handed out or moved,
  and old backups, are not deleted by the app. The full deletion concept:
  [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#deletion-concept).
- **Verifying:** drag in the `.json` file → ✓ valid / ✗ revoked / ✗ not registered (changed or forged).
  Command line: `privchain cert verify <file>.json` (exit 0 valid, 3 unknown, 4 revoked).
- **Revoking:** in the list "Von dir ausgestellt". Only the original issuer can revoke; the blockchain enforces this.

Data protection and limits:
- The blockchain only stores `SHA-256(issuer key + content + 128-bit salt)`, signed with your issuer key. No names,
  no details, and because of the salt no name can be guessed by trial. Because the issuer key is included, nobody can
  register a copied fingerprint before you.
- Certificate files from 1.12 (`"version": 2`) can only be verified by PrivChain 1.12 or newer.
- The issuer key is the same for all certificates, so they can be attributed to you. The issuer name is
  self-declared; what is reliable is the **issuer address**, if it is known from a trustworthy source.
- Only someone with access to this blockchain can verify. Without a network that is only you (or whoever gets a copy
  of your blockchain).

## External apps (e.g. CIVITAS)

Other programs on the same PC can issue certificates and notarize files. Create an **API key** in the settings
(shown only once; creating a new one replaces it; deleting it stops the interface). A server then runs only on
`http://127.0.0.1:8766` (port in `node.json` as `ext_port`). Every request needs
`Authorization: Bearer pck_…`; bodies are JSON. Writing only works with developer mode active and the wallet password
remembered, otherwise `423 {"error": "locked"}`. So in developer mode external apps write without a password prompt
and without a time limit, until you choose "Sperren" (lock) or quit the app. With `"bitcoin": true`,
`POST /ext/v1/notarize` sends a hidden value to the three OpenTimestamps calendars, which see your IP address.
Risks: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#api-keys-for-external-apps-and-automatic-blocks).

| Request | Body | Response |
|---|---|---|
| `GET /ext/v1/status` | – | `{version, height, genesis, wallet_ready, node_ready, auto_blocks}` |
| `POST /ext/v1/cert/issue` | `{title, holder, details?, issuer_name?}` | `{tx, doc}` (no files in "Nachweise"). From 1.12 `doc` also has `"version": 2` and `issuer_public_key`. |
| `POST /ext/v1/cert/revoke` | `{tx}` | `{id}` |
| `POST /ext/v1/cert/verify` | `{doc}` | Like `privchain cert verify` (`status`: valid/revoked/unknown), certificates v1 and v2 |
| `POST /ext/v1/notarize` | `{sha256, bitcoin?}` | `{id, salt, proof, bitcoin?: {state: pending/error, …}}` |
| `GET /ext/v1/notary/<sha256>[?salt=<hex32>]` | – | `{found, confirmed, height, time, tx, bitcoin}` |

1.12 only extended the interface; paths, error codes and existing fields are unchanged. An external app only needs
to store `salt` and `proof` (proof JSON) if third parties are to verify the notarization on **another** node. On this
PC, `/ext/v1/notary/<sha256>` finds the notarization without the salt too.

New entries only count after the next block. That is what **automatic blocks** are for (setting `auto_blocks`):
one block per minute if transactions are pending, this PC is the creator and the node password is remembered.

## Tokens (learning currency, no real monetary value)

| Action | App (page **Token**) | Command line |
|---|---|---|
| Create a token | "Neuen Token erstellen" (create new token): symbol, name, total supply | `privchain token create POINT "Club points" 10000` |
| Receive | "Neue Empfangsadresse" (new receiving address) | `privchain token receive` |
| Send | Symbol, recipient `pc1…`, amount | `privchain token send POINT pc1… 250` |
| Balance | "Guthaben anzeigen" (show balance) | `privchain token balance` |

Then, as always, **Block erzeugen** (create block). How it works:
- **Fixed supply:** the total supply is set at creation and can never be increased, not even by the creator.
- **Balances:** every address has a balance. The blockchain recomputes it from all blocks and rejects any transfer
  without cover, even if a block is correctly signed.
- **Remainder:** every sender address used is spent completely; the remainder goes to a **new address of your own**.
  On the blockchain it looks like a normal payment (no change marker, outputs in random order). The old addresses are
  empty afterwards and never used again. For payments to you, create a new receiving address each time.
- **Several addresses:** if no single address is enough, the wallet pays from several (largest first, up to 8 in one
  transfer). **Limit:** whoever sees the blockchain can tell that all sender addresses of one transfer belong to you.
- **Limits:** whole units only. Balances are public on the blockchain; amounts are not encrypted. As long as only your
  node exists, you alone decide what is valid.

## Recovery words

- **New blockchains (from 1.4):** during setup, 24 words (BIP-39) appear once. The node key and all transaction keys
  are derived from them (SLIP-0010, Ed25519, paths `7563'/0'/0'` and `7563'/1'/i'`).
- **Existing blockchains:** under **Einstellungen → Wörter einrichten** (settings → set up words). Keys created from
  then on can be recovered. Older random keys and the blockchain's node key cannot be turned into words afterwards;
  for them the **backup** stays necessary.
- **Showing the words:** for the creator the app asks for **both** passwords (wallet and node), so that the wallet
  password alone does not lead to the node key. Participants still only need the wallet password.
- **Restoring:** **Einstellungen → Wallet aus Wörtern wiederherstellen** (settings → restore wallet from words). The
  app searches the blockchain for transactions of your derived keys, including token receiving and change addresses.
  Token balances and revoking your own certificates are then fully available again. Existing wallet files are
  renamed, never deleted.
- **Limit:** the words restore keys, not the blockchain data. Without a network you still need a backup for that.
- Whoever knows the words can use your keys. Keep them only on paper and offline.
- **Creator after updating to 1.8.1:** open **Einstellungen → Wörter anzeigen** (show words) once with both
  passwords; this converts the wallet. Backups from before 1.8.1 still contain the words, protected only by the
  wallet password: make a new backup afterwards and delete old ones, or keep them as safe as the words.

## Troubleshooting

| Problem | Solution |
|---|---|
| `privchain` is not found | Activate the venv or use `python -m privchain` |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `error: wrong password or corrupted data` | Wrong password. Without the password a wallet cannot be recovered. |
| `no chain in … run privchain init` | Wrong `--data-dir`, or not initialized yet |
| Port 8765 in use | `privchain explorer --port 8800` |
| `validate` or "Vollständig prüfen" reports errors | Restore a backup, see [Backup and restore](#backup-and-restore) |
| Restore: `… ist gesperrt (noch geöffnet)` (is locked, still open) | Another application or a second PrivChain process has the file open. Close PrivChain or that program and try again. Nothing was changed. |
| `node.json ist gesperrt – läuft gerade ein anderer PrivChain-Befehl?` (node.json is locked, is another PrivChain command running?) | Another `privchain` command or the app is writing `node.json`. Wait a moment and try again. |
| PDF: `Diese Zeichen kann das PDF noch nicht darstellen: …` (the PDF cannot show these characters yet) | The DejaVu Sans font does not have these characters. Write the text without them. |
| `block timestamp too far in the future` | Check the system clock |
| "Windows protected your PC" (SmartScreen) | **More info → Run anyway**. The app has no paid Microsoft certificate. |
| Forgot the wallet password | **Einstellungen → Wallet aus Wörtern wiederherstellen** with your 24 words and a new password. Without words (blockchains before 1.4 without "Wörter einrichten") the wallet is lost. |
| Automatic backup: `Ordner nicht erreichbar: …` (folder not reachable) | Plug in the USB stick/drive or choose another target folder under **Einstellungen**. The app retries hourly. |
| Network stays at "verbinde mit dem Tor-Netzwerk …" (connecting to the Tor network) or shows "✗ Fehler" (error) | Switch the network off and on again. Check whether a firewall/virus scanner blocks `tor.exe` in the PrivChain folder. Some networks (company, school) block Tor. |
| `peer runs a different blockchain (genesis does not match)` | The address belongs to another blockchain. Ask the creator for the `.onion` address. |
| `peer sent an invalid block – rejected (…)` | The peer delivers invalid data. Nothing was taken over. Remove the peer and inform the creator. |
| `only the creator of this blockchain produces blocks …` | You are a participant. Your transactions go to the creator and land in their next block. |
| After start the genesis hash is missing, or the network reports `genesis does not match`, and the data folder contains `node.json.corrupt-…` | `node.json` was damaged and set aside. Close the app, copy `node.json` from the last backup into the data folder, start the app. |
| Transactions stay "ausstehend" (pending) | The creator is offline or has not produced a block yet. Wait until they are online. After 24 hours they expire and must be sent again. |

## Roadmap

| Phase | Status |
|---|---|
| 1 Foundation (core, genesis, blocks, transactions, validation, storage, tests) | ✅ done |
| 2 Explorer | ✅ done (read-only) |
| 3 Wallet | ✅ Keys, addresses, signatures, encrypted storage, backup, recovery words (1.4), balances (1.5), restoring a backup in the app (1.13) |
| 4 API | ✅ Read API. Write API for the desktop app (session token, one operation at a time). API keys for external apps (1.10, loopback only) |
| Desktop app + updates | ✅ Windows installer, own window, signed opt-in updates via GitHub Releases |
| 5 Network | ✅ Tor onion services (1.8), joining, sync, relaying transactions. Open: multiple authorities |
| 6 Privacy | ✅ Tor transport (1.8). One-by-one sending with random pauses, onion only for the creator, notarization with salt, certificates without local names (1.12). Open: confidential transactions, ZK proofs |
| 7 Tokens, certificates, smart contracts, plugins | ✅ Tokens (1.5), certificates (1.7). ⏳ Smart contracts, plugins not implemented |

## License

MIT, see [LICENSE](LICENSE). Bundled third-party files (jsQR, DejaVu font) keep their own licenses (see above).
