# Security concept

## Security architecture
| Layer | Measure |
|---|---|
| Cryptography | only `cryptography` (PyCA/OpenSSL). No home-made constructions. Algorithm IDs in all data formats. |
| Hashing | SHA-256 with domain separation (transaction v1/v2, block, Merkle leaf, Merkle node, certificate v2, notarization v2) |
| Transactions v2 | genesis hash as the signed field `chain` (no replay on other blockchains), own domain `privchain/tx/v2`, co-signatures (`cosigners`) for transfers with several sender addresses. v1 stays valid. |
| Signatures | Ed25519: deterministic, no nonce risk as with ECDSA, not malleable |
| Key store | Argon2id (RFC 9106: t=3, m=64 MiB, p=4) → AES-256-GCM with AAD. Atomic writes (tmp + fsync + rename), file permissions 0600 on Unix |
| Keys in memory | `SigningKey.__repr__` never prints key material. No logging of keys, passwords or payloads. |
| Inputs | exact field sets, hex lengths, size limits, type registry, no floats, bounded KDF parameters (prevents memory DoS through crafted boxes). The app only decrypts content from the blockchain with exactly the standard parameters, each box at most 256 MiB, checked before Argon2id runs. New encrypted v2 transactions must use the standard parameters. |
| Database | parameterized SQL statements (no injection), atomic block writes, `synchronous=FULL`, the explorer opens the DB **read-only** |
| Explorer | binds only to loopback, Host header allowlist (DNS rebinding), GET only, strict CSP without inline scripts, `textContent` instead of `innerHTML`, no access log, no error details to the client |
| Desktop app | own window (WebView2, private mode), server only on a random loopback port. Write actions only with a 256-bit session token in the `X-PrivChain-Token` header (constant-time comparison). A custom header forces a CORS preflight that the server never allows, so no CSRF. Only `application/json`, body ≤ 64 KiB, operations serialized. Passwords are asked per action and not kept in memory, except in developer mode (memory only). |
| Updates | only after consent (opt-in), only HTTPS with certificate verification. Ed25519 signature over version + SHA-256 of the file, public key built in, only newer versions, size limit 200 MB. Without a built-in key (developer builds) no connection is made. |
| Backup/restore | backup via the SQLite backup API (consistent), never overwrites. First into `<target>.partial`, renamed only on success; name collisions in the same second get `-2`, `-3`. `node.json` is written under a lock and atomically (temp file + `os.replace`). The backup also contains `tor/hs` (onion keys, unencrypted, from 1.13). Restore (`backup.py`, app and CLI) checks first and changes nothing while doing so, renames the previous state to `*.before-restore-<time>` (never deletes), rolls back on errors and leaves the network off. `tor/hs` only from a creator backup. A backup of another blockchain only after a second confirmation. `node.json` is protected between app and CLI by a file lock. |
| Integrity | `privchain validate` and "Vollständig prüfen" (full check) = SQLite `integrity_check` + full cryptographic check of the blockchain + genesis pin. The app checks fully at start; read requests then use the stored result plus new blocks (see [ARCHITECTURE.md](ARCHITECTURE.md)). |

### Deliberate decisions
- **SHA-256 instead of SHA-3:** more widely supported, hardware-accelerated, no known weakness. SHA-3 can be added
  via `alg`.
- **No X25519/HKDF in PrivChain itself:** Tor (onion services) encrypts and authenticates the channel between nodes.
  There is deliberately no extra TLS or Noise layer. An own key exchange only comes with recipient encryption.
- **BIP-39 words:** deliberately a second way to the keys. They are shown once during setup, with a warning (paper,
  offline). Derivation per SLIP-0010, hardened paths only, as Ed25519 requires.
- **Own Bitcoin check without an own Bitcoin node:** two independent explorers must return identical headers, plus
  proof of work above a high minimum difficulty (target ≤ 2^188). A forgery would have to compromise both TLS
  connections and also compute ≥ 2^68 hashes. An own Bitcoin node would be stronger, but disproportionate for a
  private PC.
- **The app's write API only with a session token. External apps only with an API key (see below).** The token is
  created anew at every app start and exists only in the app window. The explorer from the CLI stays read-only.
- **API key for external apps:** loopback only, only the SHA-256 is stored, writes only with a remembered wallet
  password (developer mode), and then without a password prompt. With `"bitcoin": true`, `POST /ext/v1/notarize`
  triggers a Bitcoin anchoring; the OpenTimestamps calendars see the IP address. See THREAT_MODEL.md.
- **Developer mode:** convenience against security, deliberately opt-in. Passwords stay in memory without a time
  limit until "Sperren" (lock) or app exit. Malware with user rights can read them there. See THREAT_MODEL.md.
- **Update signing key in GitHub Actions:** convenient, but whoever takes over the GitHub account can sign updates.
  Countermeasures: the private key `UPDATE_SIGNING_KEY` is used only in **one** separate signing job. It downloads
  the finished installer as an artifact, installs only a hash-pinned `cryptography` and signs. The build job needs no
  secret; the public key is committed as `UPDATE_PUBKEY` in `privchain/updater.py`. Actions are pinned by commit SHA,
  build dependencies to exact versions. Plus two-factor sign-in. Stricter, but more work, would be signing locally on
  an offline PC.
- **Words only with both passwords:** for the creator, the node key (authority) is also derived from the words.
  `/api/words/show` therefore also requires the node password there (otherwise HTTP 400). `user.wallet` only
  contains the SLIP-0010 node `7563'/1'` (key + chain code) for the user keys; the words are stored encrypted in
  `node.wallet`. Wallets from 1.4–1.8 are converted the next time the words are shown with both passwords (or on a
  restore). Participants (without `node.wallet`) still only need the wallet password.
  **Limit:** older copies of `user.wallet` (backups before 1.8.1, `*.before-recovery-*`) still contain the words and
  reveal the node key with the old wallet password alone. Remedy: back up again after the conversion and delete old
  copies. Only a new blockchain with new words fully helps.
- **P2P limits:** block ≤ 4 MiB, responses ≤ 8 MiB, Host header check, 30 s socket timeout, ≤ 32 connections, ≤ 60
  incoming transactions per minute in total and ≤ 10 per Tor circuit, mempool entries expire after 24 h. Responses
  without app version, `Date` and `Server` headers. Every error in peer data becomes `PeerError` and only stops the
  sync with that peer. Details: ARCHITECTURE.md.
- **Peer list unencrypted:** the peers' onion addresses are stored in plain text in `node.json` and thus in every
  backup. Encrypting them would mean that sync only runs after the wallet password is entered. See THREAT_MODEL.md
  (risk 15).
- **Onion service only for the creator or on request:** participants are not reachable by default. This drops the
  participant-to-participant network, but a participant does not expose a permanently reachable service.
- **No Microsoft code signing:** as a result, a SmartScreen warning on first installation. The integrity of updates
  is secured independently by our own Ed25519 signature. Costs and variants (OV, EV, cloud signing):
  [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md).
- **No plugin loader in v1:** Python cannot isolate plugin code effectively. A loader for third-party code would be a
  back door. Extensions are source modules (transaction types, consensus). For real isolation, WebAssembly (e.g.
  wasmtime) is the right way later, also for smart contracts.

### Key lifecycle
| Step | Implementation |
|---|---|
| Generation | Ed25519 via the OpenSSL CSPRNG |
| Storage | encrypted only (wallet file) |
| Backup | `privchain backup` copies the encrypted wallets too |
| Recovery | `privchain restore` + password, or 24 BIP-39 words → SLIP-0010 derivation. The words are stored encrypted in the wallet (for the creator in `node.wallet`) and only shown after entering the password (for the creator both passwords). Recovery also finds token receiving and change addresses and the issuer key. |
| Rotation | users: automatic (one-time keys). Password: `wallet change-password` (new salt and nonce). Node key: only possible with multi-authority consensus. |
| Revocation | not in v1. A blockchain cannot "forget" anything. With multi-authority, genesis governance can remove keys. |

## Security checklist
- [x] no home-made cryptography
- [x] private keys never in plain text on disk
- [x] no keys or passwords in output or logs (`repr` protected, test exists)
- [x] minimum password length, password confirmation on `init`
- [x] all external inputs (transactions, blocks, encrypted boxes, URL parameters) validated and bounded
- [x] parameterized SQL statements
- [x] explorer: loopback only, read-only, host check, CSP, no external resources
- [x] no telemetry, no tracking, no connection without explicit consent: updates (GitHub, opt-in, otherwise only on
  clicking "Jetzt nach Updates suchen", user agent `privchain-updater`), OpenTimestamps calendars only on click or when
  an external app with an API key sends `"bitcoin": true` (over Tor when the network is on, otherwise the calendars see
  the IP address), Bitcoin check (blockstream.info, mempool.space) only on click, Tor network only after switching it on
- [x] v2 transactions bound to the blockchain, certificate fingerprint bound to the issuer key, notarization with salt,
  tested (`tests/test_txv2_112.py`)
- [x] own transactions one by one, with a random pause and their own Tor connection, OpenTimestamps over Tor, tested
  (`tests/test_privacy_112.py`)
- [x] no names in new local certificate copies, "Lokale Kopie löschen" (delete local copy), tested
  (`tests/test_certs_gdpr_112.py`)
- [x] backup without overwriting, restore only after validation
- [x] atomic writes for wallets and blocks
- [x] tamper detection tested
- [x] write API only with session token, CSRF-protected, tested
- [x] external API: loopback only, key stored only as SHA-256, tested (`tests/test_extapi.py`)
- [x] updates only with consent, signed, no downgrade, tested
- [ ] two-factor sign-in on the GitHub account (user's task)
- [ ] turn on disk encryption on the PC (BitLocker): user's task, protects plain-text payloads in `chain.db` and the peer list in `node.json`
- [ ] delete backups from before 1.12 once they are no longer needed: user's task, they contain full certificate copies with names
- [ ] external code audit before any use with real values

## Dependency audit
| Package | Purpose | Reason |
|---|---|---|
| `cryptography` ≥ 44 | Ed25519, AES-GCM, Argon2id | Python Cryptographic Authority, OpenSSL backend, actively maintained, regularly audited |
| `opentimestamps` ≥ 0.4.5 | Bitcoin anchoring (reference library of the OTS protocol, LGPL-3.0) | brings `python-bitcoinlib` (data structures only, no wallet) and `pycryptodomex` (RIPEMD-160/Keccak for OTS operations). Network access only on user action, only to built-in calendars. |
| `mnemonic` ≥ 0.21 | BIP-39 words and seed (Trezor reference implementation, MIT) | pure Python library with the official word lists. Key derivation (SLIP-0010) is in `crypto.py` and checked against the official test vectors. |
| Tor (Expert Bundle, Windows installer only) | onion services and SOCKS for the P2P network | downloaded from the Tor Project at build time, **fixed version (`TOR_VERSION`) with pinned SHA-256 (`TOR_SHA256`) in `release.yml`**, and only bundled if the hash **and** the PGP signature from the Tor Browser developer key `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` match. Otherwise the build stops. Bumping the pin: [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md). On Linux the system `tor` is used. |
| `pywebview` (desktop app only) | native window via Microsoft WebView2 | widely used, BSD license. Loads no external content; the app only shows the local page. |
| `jsQR.js` 1.4.0 (vendored, Apache-2.0) | reading QR codes in the explorer | unchanged copy of `jsqr@1.4.0/dist/jsQR.js` (npm integrity sha512 checked), stored locally in `privchain/static/`, no CDN. **Pinned:** SHA-256 `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859`; a test fails on any difference. Contains no network access (the only URL is in a comment). Updates only deliberately: change file, hash and test together. |
| DejaVu Sans 2.37 (bundled, Bitstream Vera license with DejaVu changes) | font for PDFs (Unicode names) | `privchain/fonts/DejaVuSans.ttf` and `DejaVuSans-Bold.ttf` from the official release, license in `privchain/fonts/LICENSE-DejaVu.txt`. SHA-256 of the files fixed in `report.py`; other files are not read. Only read locally, nothing is downloaded. |
| `pyinstaller`, Inno Setup (build only) | .exe and installer | run only in GitHub Actions, not on your PC. Inno Setup with fixed version and SHA-256 (`INNO_VERSION`, `INNO_SHA256`). |
| Standard library | sqlite3, http.server, json, hashlib, secrets, argparse | no third-party dependency |

Checking for known vulnerabilities (needs internet):
```powershell
pip install pip-audit
pip-audit
```
Recommendation: update `cryptography` regularly (`pip install -U cryptography`), because it ships OpenSSL.

## Test concept
| Level | Content | File |
|---|---|---|
| Unit | signatures, encryption, wrong passwords, KDF limits, key redaction | `tests/test_crypto_wallet.py` |
| Unit | serialization, Merkle properties, validation and tampering of transactions | `tests/test_chain.py` |
| Network | two real nodes over loopback: joining, blocks, tokens in both directions, relaying transactions, foreign blockchain, tampered block, peer management, size and mempool limits, cancelling; SOCKS5 protocol; **in CI two nodes over the real Tor network** | `tests/test_network.py` |
| Certificates | no plain text in the blockchain, random value, changed content, wrong issuer address, revocation only by the issuer, double revocation, double issuing, file names without path traversal, backup, CLI exit codes | `tests/test_certs.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Auto backup | schedule, pruning to 10, foreign folders stay, missing target folder, no target inside the data folder | `tests/test_autobackup.py`, `tests/test_app.py` |
| Tokens | rules (overdraft, foreign balance, duplicate symbols, unknown token), change, multiple sources, double spend in the mempool, **correctly signed block with an uncovered transfer**, API, CLI | `tests/test_tokens.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Recovery | SLIP-0010 and BIP-39 test vectors, derivation, old wallets, recovery incl. node key, old blockchains | `tests/test_recovery.py`, `tests/test_app.py` |
| Bitcoin check | valid header with real work, diverging explorers, outage, wrong Merkle root, too little work; in CI real block 840000 | `tests/test_anchor.py` |
| PDF | escaping, structure, export without path traversal | `tests/test_report.py`, `tests/test_app.py` |
| Anchoring | stamping/updating, calendars never see the file hash, partial and total outage, no foreign URLs, storage, export without path traversal, backup | `tests/test_anchor.py`, `tests/test_app.py` |
| Network (CI only) | real stamping at the OpenTimestamps calendars | `tests/test_anchor.py` (`PRIVCHAIN_NETWORK_TESTS=1`) |
| Notarization | type validation (no file names), pending/confirmed, repeated, tampered index, migration v1→v2, CLI notarize/verify incl. changed file, API | `tests/test_chain.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Integration | building the blockchain, duplicates, foreign authority, 6 kinds of tampering, re-signed forgery, replaced blockchain, timestamps, backup, read-only, migrations | `tests/test_chain.py` |
| App/updater | write API (flow, wrong passwords, token, CSRF, host), signature check, downgrade, tampered file, no connection without key | `tests/test_app.py` |
| External API | key stored only as SHA-256, deleting and recreating, wrong keys, session token does not count as API key, foreign Host header, CORS preflight, "locked" without developer mode, certificates and notarization incl. `bitcoin`, automatic blocks | `tests/test_extapi.py` |
| End-to-end | CLI `init → tx → block → validate → tamper-demo`, explorer API, headers, DNS rebinding, POST refused | `tests/test_explorer_cli.py` |
| Format v2 (1.12) | replay on a foreign blockchain, certificate front-running, notarization of known files not findable, transfer with several inputs and outputs (full spending, random order), every creation path gives v2, blockchain from 1.11 and mixed v1/v2 blockchain valid | `tests/test_txv2_112.py` |
| P2P hardening (1.12) | no version/`Date`/`Server`, shape of `/p2p/info`, 426 for old clients only from a v2 block, diverging chain in both directions, limit per circuit, torrc with/without onion service, SOCKS authentication | `tests/test_p2p_hardening_112.py` |
| Privacy (1.12) | one-by-one sending with pause and own SOCKS credentials, no resend after 4xx, no v2 to protocol-1 peers, OpenTimestamps one by one with pause and over Tor | `tests/test_privacy_112.py` |
| Certificates GDPR (1.12) | no names in `data/certs` and backups, "Lokale Kopie löschen" removes only matching files, verifying with the recipient's file | `tests/test_certs_gdpr_112.py` |
| KDF and supply chain (1.12) | 1 GiB box rejected without running Argon2id, non-standard parameters rejected; no "latest" downloads, SHA-256 pins, `--require-hashes` | `tests/test_kdf_112.py`, `tests/test_supply_chain_112.py` |
| Status (1.12) | `privchain status` shows the real network status, version matches `pyproject.toml` | `tests/test_status_112.py` |
| Performance (1.13) | state and check cache, sync without replaying per block, cache after replacing the DB file, cheap checks first | `tests/test_perf_113.py`, `tools/bench_sync.py` |
| Network and joining (1.13) | own stop signal per run, start/stop under lock, file lock for `node.json`, network off again after a failed join, write lock until genesis confirmation | `tests/test_net_113.py`, `tests/test_api_113.py` |
| Backup/restore (1.13) | `tor/hs` in the backup, full and repeated restore, rollback on errors, onion only from a creator backup, other blockchain | `tests/test_backup_113.py`, `tests/test_api_113.py` |
| Inputs, PDF, CLI, UI (1.13) | no keys on invalid input, whitespace, lengths, upper-case addresses, double notarization, Unicode in the PDF, exit codes, new commands, no over-allocation | `tests/test_input_113.py`, `tests/test_pdf_113.py`, `tests/test_cli_113.py`, `tests/test_ui_113.py` |

Run: `python -m unittest discover -s tests -t . -v`. The tests use weak KDF parameters only for speed; production code
always uses the RFC 9106 values.
Useful later: property-based tests (Hypothesis) for validation, fuzzing of the JSON inputs.
