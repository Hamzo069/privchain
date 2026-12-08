# Threat model (as of 1.13)

## Assets
1. Integrity of the blockchain data
2. Confidentiality of private keys
3. Confidentiality of encrypted transaction content
4. Unlinkability of transactions and identity (pseudonymity)
5. Availability of the local data (backup)

## System boundary
Without the network switched on: one computer, one node, no connections. The explorer listens only on 127.0.0.1.
With the network switched on (opt-in): connections to peers **only over Tor onion services**.
Other outgoing connections only after consent or on an explicit click (updates, OpenTimestamps, Bitcoin check), and
when an external app with an API key requests a Bitcoin anchoring (OpenTimestamps). In the app, OpenTimestamps runs
over Tor when the network is on, otherwise directly.

## Attackers and assessment

| # | Attacker / risk | Status | Measure / limit |
|---|---|---|---|
| 1 | Network observer | protected (peers) / **not** (opt-in services) | Peer traffic runs only over Tor (end-to-end encrypted, onion addresses instead of IPs). An observer only sees *that* Tor is used. With the network on, the app queries OpenTimestamps calendars over Tor, each request over its own Tor connection. If Tor is not ready, it aborts instead of connecting directly. **Limit:** updates (GitHub), the Bitcoin check (blockstream.info, mempool.space) and OpenTimestamps with the network off (also `privchain anchor` and `anchor-update`, which refuse while the network is on) run directly over HTTPS. Observer and service see your IP address and the time, the explorers also the block number. These calls only happen after consent or a click, OpenTimestamps also on request of an external app with an API key. |
| 2 | Operators of other nodes | protected (integrity) / partly (availability) | Every received block is fully checked (creator's signature, hash chain, balances, certificate rules); a malicious peer cannot inject anything invalid. It can **withhold** blocks. It sees which transactions a node sends it, but not the node's IP. Since 1.12 each transaction arrives on its own, after a 5–60 s random pause and over its own Tor connection, no longer bundled after each sync. It learns neither the app version nor the node's clock (`/p2p/info` without version, responses without `Date` header). It knows the blockchain contents, which are public to all participants anyway. |
| 3 | Access to network traffic | protected | Tor encrypts; the onion address authenticates the other side (no MITM without the private onion key). Explorer: Host header check, strict CSP. Local P2P server only on loopback. |
| 4 | Access to the local database | **partly** | **Reading:** plain-text payloads, timestamps and public keys are visible. Encrypted payloads are not. **Writing:** every change is detected by `validate`. A complete replacement of the blockchain is detected by the pinned genesis hash. |
| 5 | Malware on the PC | **not covered** | Malware with user rights can log keystrokes (passwords) and then use keys. No software on the same account can prevent this. Countermeasures: an up-to-date system, a separate user account, hardware wallet support in the future. |
| 6 | Compromised wallet file | protected, as well as the password | Argon2id (64 MiB, t=3) + AES-256-GCM. Addresses and labels are encrypted too. Protection depends on password strength (min. 8 characters enforced, long passphrase recommended). |
| 7 | Correlation of transactions | reduced | a new one-time address per transaction (default), random nonce. **Limit:** time, block, content and writing style can still link them. |
| 8 | Metadata analysis | reduced | timestamps only to the second, no IP, no node ID in transactions, no logs. Payload size is visible, even when encrypted. |
| 9 | Identity linking | reduced | no name fields (strict field validation rejects unknown fields). Node key (authority) and user wallet are separate. **Limit:** whatever the user writes in `--text` stays in the blockchain permanently. |
| 10 | Tampering with blockchain data | protected | hash chain, Merkle root, Ed25519 signatures, genesis pin. Tested in `tests/test_chain.py`. |
| 11 | Compromised key | partly | **User keys:** one-time keys limit the damage to one transaction. **Node key:** an attacker can sign new blocks. Current remedy: change the password and check against a backup. The wallet password alone is not enough to get to the node key via the words. Real rotation and revocation need multi-authority consensus (phase 5). |
| 12 | Supply chain | minimized | three runtime dependencies (`cryptography`, `opentimestamps`, `mnemonic`), plus `pywebview` only in the desktop app and Tor (signature-checked) only in the Windows installer. Explorer without CDN, fonts or external scripts. Updates only signed and after consent. Signing secret only in the isolated signing job, Actions pinned by commit SHA, build and CI dependencies with hashes, Tor and Inno Setup pinned to a fixed version and SHA-256 (see SUPPLY_CHAIN.md). **Limit:** whoever takes over the GitHub account with the signing secret can sign updates, hence 2FA. See SECURITY.md. |
| 13 | Replay on another blockchain | protected (v2) / **not** (v1) | v2 transactions also sign the genesis hash. A copy is invalid on any other PrivChain blockchain. **Limit:** v1 transactions (from participants on 1.8–1.11) are still accepted and can be replayed on other blockchains (decision U9; rejecting new v1 at the earliest in 1.13). |
| 14 | Pre-empted certificate (front-running) | protected (v2) | The v2 fingerprint contains the issuer's key. Whoever copies a pending fingerprint and submits it under their own key creates their own useless entry. The real certificate is still registered and `verify` names the real issuer. v1 certificates stay globally unique as before. |
| 15 | Access to the data folder or a backup (peer list) | **not protected** | The peers (onion addresses) are stored in plain text in `node.json` (`peers`), written on joining and on "Peer hinzufügen" (add peer). `node.json` is in every manual and automatic backup. Whoever sees the folder or backup knows which nodes this node talks to. Since 1.13 every backup also contains `tor/hs`, the private key of the onion address (unencrypted, as in the data folder): whoever has it can appear under this address while the real node is offline. Not encrypted because sync must run in the background even with the wallet locked (decision U4). Remedy: disk encryption, backups only on encrypted drives. |
| 16 | Spam over the P2P network | reduced | At most 10 accepted transactions per minute per Tor connection, at most 60 in total. The onion service passes on the circuit ID for this (`HiddenServiceExportCircuitID`), at most 32 streams per circuit. **Limit:** an attacker can open new circuits. The per-circuit limit only prevents a single peer from locking out all others. The real limit is the 60 per minute and `MAX_MEMPOOL`. |

## Network
- **Roles:** only the creator listed in the genesis block produces blocks (PoA). Participants replicate and relay
  their own transactions. A participant cannot forge blocks. The creator can ignore transactions (censorship) and must
  be online for transactions to be confirmed. Remedy: multiple authorities (multi-authority PoA, see the roadmap in the
  README).
- **First contact (trust on first use):** on joining, the genesis hash is shown and must be compared outside the app.
  After that it is pinned; a different blockchain slipped in is detected on every sync. Since 1.13 the node locks all
  write actions until the user confirms the hash (`join_pending` in `node.json`, survives a restart). **Limit:** the
  app cannot check whether the comparison really happened.
- **Onion address:** it is bound to the node (key in the data folder under `tor/`), not to a person. Whoever knows it
  can fetch the (public) blocks and submit transactions, nothing more. Since 1.12 only the creator publishes an onion
  service, participants only with `publish_onion: true` (switch "Für andere Teilnehmer erreichbar", reachable for other
  participants). Participants without an onion service are reachable for nobody, not even for other participants
  (decision U6). Switching it off keeps the key under `tor/hs`; switching it on again gives the same address.
- **Relaying own transactions:** each pending transaction goes to each peer on its own, after a random pause of
  5–60 s (CSPRNG) and over its own Tor connection (new SOCKS credentials, Tor separates the circuits). After
  "accepted", "already known" or a rejection (4xx other than 429) it is not sent to that peer again. The app retries
  network errors, 429 and 5xx on the next round. The state is kept in memory only. **Limit:** the pauses make
  attribution by timing harder but do not prevent it. A peer that receives a transaction first can still guess that it
  comes from the sending node.
- **Protocol version:** 1.12 speaks protocol 2 (header `X-PrivChain-Protocol: 2`). Nodes on 1.8–1.11 (protocol 1)
  keep getting blocks until the first block contains a v2 transaction. After that the server answers with 426
  "Teilnehmer muss aktualisieren" (participant must update). v2 transactions are not sent to protocol-1 peers; the
  Netzwerk page then shows "Teilnehmer muss aktualisieren". That is why the creator updates first.
- **Diverging chain:** if a peer has a different block than this node at the same height, sync reports
  "Abweichende Kette" (diverging chain, `ForkConflict`) and marks the peer. The app does not switch by itself: with one
  authority this means a backup was restored or two computers use the creator key. The user decides.
- **Abuse:** size limits (transaction ≤ 32 KiB, block ≤ 4 MiB, responses ≤ 8 MiB), mempool cap (5000), only valid
  transactions are accepted. Also: at most 60 incoming transactions per minute (10 per Tor connection), mempool entries
  expire after 24 h, Host header check, 30 s timeout, at most 32 simultaneous connections. A peer that sends invalid or
  unfitting data only ends the sync with itself (`PeerError`).
- **Limit:** temporal patterns (when a node is online, when transactions appear) can allow conclusions. Tor protects
  the IP, not the behaviour.

## Notarization
- Since 1.12 the blockchain only holds `commit = SHA-256("privchain/notary/v2" ‖ salt ‖ file hash)` with 128 bits of
  randomness. Whoever has a known file (e.g. a public form) cannot find it in the blockchain without the salt. The salt
  is stored locally in `notary/<file-hash>.json` (also in the backup) and in the proof (PDF line "Salt",
  `… - Nachweis.json`).
- **Consequence for third parties:** on your own node the file is enough. On any other node the check needs the file
  **and** the salt (`privchain verify --salt`, app field "Salt aus dem Nachweis", `GET /ext/v1/notary/<sha>?salt=`).
  Whoever loses the proof and can no longer reach the notarizing node can no longer prove the notarization. There is
  always a salt; there is no option without one (decision U1).
- Notarizations from before 1.12 store the bare SHA-256 of the file. **Whoever has the same file** can still check for
  them whether and when it was notarized.
- The hash is computed in the app window (WebCrypto) or locally in the CLI. The file is never transmitted.
- **Evidential value:** with only one node the timestamps are self-issued. The optional **Bitcoin anchoring via
  OpenTimestamps** helps against back-dating.
- **OpenTimestamps:** only on an explicit click or command, or when an external app with an API key sends
  `POST /ext/v1/notarize` with `"bitcoin": true`. What is sent is `SHA-256(file_hash ‖ 128-bit random)`, as in the
  reference client. So the calendars cannot check whether a known file was anchored, and two anchorings cannot be
  linked. They see the IP address. When updating, only the three built-in calendars are contacted, never URLs from a
  proof file (no SSRF, no tracking via crafted proofs). The app checks the block headers itself on click (next point);
  independently of that, the `.ots` file can be checked with any OpenTimestamps tool.
- **Own Bitcoin check:** only on click. Headers from blockstream.info **and** mempool.space must be identical, plus
  block hash, minimum proof of work and the proof's Merkle root. The explorers see the IP address and block number.
  The block number roughly reveals when something was anchored, but not what.

## Tokens
- Balances and amounts are visible to anyone with access to the blockchain. New receiving addresses per payment make
  linking across payments harder.
- v2 transfers have 1–8 sender and 1–8 recipient addresses in random order. Each sender address is spent completely;
  the remainder goes as an ordinary output to a new address of your own. There is no `change` field any more.
  **Limit:** all sender addresses of one transfer visibly belong to the same wallet (common-input heuristic, decision
  U7). In 1.11 this was no better: there, several transfers went to the same recipient at the same time. With two
  outputs the remainder can often be guessed from round amounts. v1 transfers in older blocks still name the change
  address in the `change` field. The remedy would be confidential amounts (confidential transactions, see the table
  below).
- No monetary value and no exchange. With a single node the operator is the sole authority.

## Certificates
- No plain text in the blockchain: only `SHA-256("privchain/cert/v2" ‖ issuer key ‖ canonical content with 128-bit
  salt)` (v1 without issuer key). Without the certificate file, neither the content can be found nor a guessed name
  confirmed.
- Certificate files v2 (`version: 2`, with `issuer_public_key`) can only be verified by PrivChain 1.12 or newer. A
  node on 1.11 reports them as unknown.
- All certificates of one issuer can be linked via the issuer address. This is intended (attributability).
- Whoever has the certificate file knows the name and content. It is as confidential as a paper certificate.
- An attacker can enter any issuer name. Only comparing the issuer address protects.

### Deletion concept
- **Blockchain:** it only holds the fingerprint and the issuer address. No name, no title, no details. Without content
  and salt the fingerprint cannot be attributed to a person, not even by the issuer once they have deleted the
  certificate file. Entries in the blockchain cannot be deleted, only revoked.
- **Full certificate (names, details, salt):** created only once when issuing, as
  `Zertifikat <title> <start of transaction ID>.json` and `.pdf` in `Documents/PrivChain Nachweise`, and as the
  response to the caller (app, external app). These files are for the recipient. Afterwards the app cannot recreate
  the PDF.
- **Local list (`data/certs/<tx>.json`):** since 1.12 only contains title, date, transaction ID, fingerprint and issuer
  address. No names, no details, no salt.
- **Old copies (before 1.12):** contain the full certificate. The app does not delete them automatically but shows
  them as "alte Kopie mit Namen" (old copy with names) (decision U5).
- **"Lokale Kopie löschen"** (delete local copy): shortens an old copy to the reduced entry. The reduced entry always
  stays; it contains no personal data and is needed for revoking. The button also deletes the files (`.json` and the
  `.pdf` with the same name) directly in the `PrivChain Nachweise` folder whose JSON names exactly this transaction.
  Other files stay, as do copies handed out or moved. No password needed; nothing changes in the blockchain.
- **Backups:** every backup copies `data/certs`. Backups from before 1.12 therefore still contain the full old copies
  with names and salt. Automatic backups disappear after 10 runs (`AUTO_BACKUP_KEEP`); the user deletes manual ones.
- A certificate is **fully deleted** only when issuer and recipient have deleted their certificate file and no old
  backup contains it any more.

## Developer mode
In developer mode the running app remembers the wallet and/or node password so that write actions do not ask for it
every time. Each password is checked against the real key before it is remembered. It is kept **only in the memory**
of the app process: never on disk, in `node.json`, backups, logs, error messages or API responses, and the browser
never gets it back. There is no time limit. It is cleared by "Sperren" (lock) or by quitting the app.
**Risk:** while the mode is on, **anyone who can use the open app window** can, without a password, send
transactions, produce blocks, issue tokens and certificates, show the recovery words and even change the password.
With an API key, external apps also write without a password prompt (next section). Malware with user rights (risk 5)
can also read the password from process memory. Python cannot overwrite strings safely; copies can stay in RAM until
the memory is reused (even after "Sperren"). Therefore: only for developing and testing, not with real values, and lock
before leaving the computer.

## API keys for external apps and automatic blocks
An API key (`pck_…`) created in the settings opens a small interface only on `127.0.0.1` (default port 8766). The app
stores only the SHA-256 of the key; it is shown exactly once. **Risk:** any program **on this PC** that knows the key
can, while developer mode with a remembered wallet password is active, issue and revoke certificates and notarize file
hashes without any further prompt. With `"bitcoin": true` it also triggers a Bitcoin anchoring: the three
OpenTimestamps calendars receive an obscured value and see your IP address, without you clicking.
Without a remembered password the interface answers write actions only with "locked"; it never accepts passwords.
It cannot be reached from the network (loopback only, host check, no CORS). Malware with user rights can read the key
from the external app's configuration (risk 5). Deleting the key stops the server immediately; creating a new one
invalidates the old one. The app produces **automatic blocks** only if the setting is on, this computer is the creator
and the node password is remembered in developer mode, at most once per minute.

## Recovery words
- They are a full key. Whoever sees them can use all derived keys. They are never stored in plain text (only in the
  encrypted wallet) and only shown after entering the password. For the creator both passwords are needed, because the
  node key also follows from the words.
- Malware that reads the screen while the words are shown can steal them (see attacker 5).

## What anonymity can and cannot be achieved

**Achieved:** pseudonymity. Transactions carry no names. By default every transaction has its own key that is never
reused. The wallet file does not reveal which addresses belong together. Encrypted payloads cannot be read without
the passphrase.

**Not achieved and not promised:**
- **No absolute anonymity.** Contents, times and sizes stay visible and can be correlated.
- With a single node the operator is the author of all blocks.
- Whoever has the wallet file **and** the password sees all own addresses.
- Data in a blockchain is practically **impossible to delete**. Personal data does not belong in it, not even
  encrypted (encryption can be broken in the future, e.g. through weak passphrases).
- In the network Tor protects the IP address. Random pauses and separate Tor connections blur temporal patterns but
  do not hide them. There is no Dandelion++-style relaying. Updates and the Bitcoin check always see the IP,
  OpenTimestamps only with the network off.
- The peer list in `node.json` and in backups shows whom this node talks to (risk 15).

## Assessment of future privacy technologies (phase 6)
| Technology | Benefit | Risk / effort | Recommendation |
|---|---|---|---|
| Tor transport | hides IP addresses | low, established software | ✅ implemented (I2P not planned) |
| Dandelion++ | makes finding the origin harder | medium | open. 1.12 only has random pauses and separate Tor connections. |
| Confidential transactions (Pedersen + Bulletproofs) | hides amounts | high | open. Only with audited libraries (e.g. dalek). |
| zk-SNARKs/STARKs | proofs without disclosure | very high, trusted setup or performance | only for clearly defined proofs. Libraries: arkworks, halo2. |
| Selective disclosure (BBS+ / SD-JWT) | identity proofs | medium | with the identity phase |
| Ring/stealth addresses | recipient unlinkability | high | open |
