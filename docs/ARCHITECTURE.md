# Architecture

## Principles
1. **One module, one responsibility.** Cryptography only in `crypto.py`, SQL only in `storage.py`.
2. **Data describes itself.** Every stored object carries `version` or `alg` fields. New methods can be added, old
   data stays readable.
3. **Deterministic serialization.** Hashes and signatures are computed over canonical JSON (sorted keys, no
   whitespace, UTF-8, **no floats**). The same data always gives the same bytes.
4. **Domain separation.** Every hash and every signature has a prefix (`privchain/tx/v1`, `privchain/tx/v2`,
   `privchain/block/v1`, `privchain/cert/v2`, `privchain/notary/v2`, Merkle leaf 0x00, node 0x01). So a signature
   can never be valid in another context.
5. **Only real extension points.** These are the transaction type registry, the consensus interface, the storage
   contract, migrations and the `extra` field in the header. No speculative code for later phases.

## Data model

### Transaction
```json
{ "version": 1, "type": "data", "timestamp": 1796094276,
  "nonce": "<128 bit random>", "sender": "<Ed25519 public key>",
  "payload": {"text": "…"}  |  {"sealed": {kdf, cipher}},
  "signature": "<Ed25519>", "id": "<SHA-256>" }
```
- `id = SHA-256("privchain/tx/v1" ‖ canonical(body))` with `body` = all fields except id/signature.
  The ID does not contain the signature, so signature malleability cannot change the ID.
- `nonce` turns identical content into different transactions and prevents replay (duplicate IDs are rejected).
- Timestamps in seconds only. Milliseconds would add a fingerprinting signal.
- Strict validation: exact field set, hex lengths, size limit 16 KiB, text ≤ 4096 characters, bounded KDF parameters.

### Transaction v2 (from 1.12)
```json
{ "version": 2, "chain": "<genesis hash>", "type": "transfer", "timestamp": …, "nonce": …, "sender": …,
  "payload": {…}, "signature": …, "id": …, "cosigners": [{"pub": …, "sig": …}] }
```
- `id = SHA-256("privchain/tx/v2" ‖ canonical({version, chain, type, timestamp, nonce, sender, payload}))`. The
  signature and all co-signatures cover the same bytes; `signature` and `cosigners` are not part of the ID.
- `chain` binds the transaction to one blockchain. `tx.validate` stays stateless. The comparison with the genesis
  hash happens in `validate_block` and `Blockchain.submit` ("Transaktion gehört zu einer anderen Blockchain.").
- `cosigners` only for `transfer` with more than one sender address: 1–7 entries, sorted by `pub`, without `sender`.
- The software always creates new transactions as v2 (`tx.create(..., chain=Blockchain.chain_id)`). v1 stays valid
  because participants on 1.8–1.11 keep sending it. A blockchain may mix v1 and v2 transactions; the block format
  stays version 1.
- Encrypted `data` payloads v2 must have exactly the standard KDF parameters (Argon2id t=3, m=64 MiB, p=4).

### Block
```json
{ "header": { "version": 1, "height": 1, "timestamp": …, "prev_hash": …, "merkle_root": …,
              "tx_count": 2, "consensus": {"type": "poa", "authority": …, "signature": …}, "extra": {} },
  "hash": "<SHA-256>", "txs": [ … ] }
```
- `hash = SHA-256("privchain/block/v1" ‖ canonical(header without consensus.signature))`.
- The consensus signs the hash. `extra` is reserved for future, versioned extensions and is hashed too.
- Merkle tree with domain separation. An odd node is **passed up instead of duplicated** (avoids the ambiguity from
  Bitcoin CVE-2012-2459).
- The genesis block (height 0, prev_hash = 0…0) holds the consensus engine and the authority list in `extra`.

### Validating a block (`chain.validate_block`)
Field set and version → size → height = predecessor + 1 → `prev_hash` = hash of the predecessor →
timestamp ≥ predecessor and ≤ now + 120 s → binding of v2 transactions to this blockchain → Merkle root →
block hash recomputed → consensus signature → each transaction individually (ID, signature, type) → no duplicate
transaction in the blockchain → ledger rules. Since 1.13 the cheap checks come first: a forged block fails on one
signature instead of up to a thousand. For a block broken in several ways, a different error may therefore be
reported than before; exactly the same blocks are accepted.
`validate_chain` does this for every block from the **raw stored data** and also compares the genesis hash with the
value pinned in `node.json`.

**Cached check (from 1.13):** the app's read requests (dashboard, proofs, export) use `Blockchain.validation()`: the
result of the last full check, extended by the blocks added since. The key is the real path of the database, the
height and the tip hash. A full check runs at app start (in the background), on "Vollständig prüfen" (full check,
`/api/validate?full=1`) and on `privchain validate`. For read requests `integrity_check` runs again when the tip has
changed, at most every 10 minutes (`storage.integrity_cached`). **Limit:** a block below the tip that was changed
directly in the database is only noticed at the next full check.

## Modules
| Module | Task | Extension |
|---|---|---|
| `crypto.py` | SHA-256, Ed25519, Argon2id, AES-256-GCM, CSPRNG | new algorithms via new `alg` values |
| `serialize.py` | canonical JSON | – |
| `tx.py` | transactions, addresses, type registry | `@register_type` |
| `block.py` | header hash, Merkle root | `extra`, `BLOCK_VERSION` |
| `consensus.py` | `Consensus` interface, `ProofOfAuthority` | new class + `ENGINES` |
| `chain.py` | genesis, mempool, block production, validation, state and check cache | – |
| `storage.py` | SQLite, migrations, backup | another backend with the same methods |
| `backup.py` | check (`check`) and restore (`restore`) backups, shared by app and CLI | – |
| `filelock.py` | file lock for `node.json` between app and CLI | – |
| `wallet.py` | encrypted key store | new format version |
| `ledger.py` | balances and certificate status, computed by replaying all blocks | rule per transaction type |
| `tokens.py` | the wallet's token operations, shared by app and CLI | – |
| `certs.py` | issue, verify, revoke certificates | – |
| `anchor.py` | optional Bitcoin anchoring via OpenTimestamps, over Tor when the network is on (`TorCalendar`), "Alle aktualisieren" (update all) one by one with 10–60 s pauses (`refresh_all`) | – |
| `notary.py` | notarization v2 with salt: create, local salt store `notary/<file-hash>.json`, search with known or given salts, proof JSON (`privchain-notary-proof`) | – |
| `report.py`, `ttf.py`, `fonts/` | one-page PDF proof without extra dependencies. DejaVu Sans font embedded as a subset (from 1.13); the font files are checked by SHA-256 before reading | – |
| `explorer.py`, `static/` | local read API and web UI, write API of the desktop app | – |
| `extapi.py` | API for external apps, only on 127.0.0.1, protected by an API key | – |
| `app.py` | desktop app: local server and its own window (pywebview) | – |
| `updater.py` | signed opt-in updates via GitHub Releases | – |
| `cli.py`, `node.py` | operation, data directory | – |

### Transaction types
| Type | Payload | Purpose |
|---|---|---|
| `data` | `{"text": …}` or `{"sealed": …}` | free data, optionally encrypted |
| `notary` | v1 `{"sha256": <64 hex>}`, v2 `{"commit": <64 hex>}` | proof of existence of a file. Deliberately without name and size. v2: `commit = SHA-256("privchain/notary/v2" ‖ salt(16 bytes) ‖ file hash)` |
| `token_create` | `{"symbol", "name", "supply", "to"}` | token with a fixed supply, all of it to `to` |
| `transfer` | v1 `{"token", "to", "amount"[, "change"]}`, v2 `{"token", "inputs": [{"from", "amount"}], "outputs": [{"to", "amount"}]}` | v1: transfer from the signer; with `change` the remainder moves to a new address. v2: 1–8 inputs, 1–8 outputs, each without duplicates and in random order. Signers = inputs (exactly). Each input states its amount (0 < amount ≤ balance of the address), sum of inputs = sum of outputs, no output to an input. The wallet always spends each address completely; others cannot invalidate a pending transfer by paying to an input address. |
| `cert_issue` | `{"digest": <64 hex>}` | register a certificate (fingerprint with salt only). v2: `SHA-256("privchain/cert/v2" ‖ issuer key ‖ canonical(content))`, in the ledger per (fingerprint, issuer address) |
| `cert_revoke` | `{"cert": <tx id>}` | revocation, only by the same issuer key |

### State (ledger)
`ledger.py` computes balances by replaying all blocks. No state is stored; the blocks are the only source of truth.
`validate_block` applies each block to a copy of the state, and only valid blocks change it. So submitting, block
production and `validate_chain` check the same rules. Since 1.13 `chain.py` keeps the state per database in memory
(`ChainState`, key: real path, height, tip hash) and extends it block by block. It is only recomputed when the stored
tip no longer belongs to the blockchain. As a result, sync, submitting and block production no longer replay the
whole blockchain for every block.

## Storage
SQLite with `PRAGMA synchronous=FULL`. Blocks are stored as canonical JSON. The `txs` table is only an index
(ID → block, position), not a second source of truth. A block is written together with its index and its removal from
the mempool in **one** transaction. The blockchain can be inspected with any SQLite tool and checked with
`privchain validate` independently of the web interface. The schema is versioned via `PRAGMA user_version` (v2: table
`digests` as an index of notarized hashes). `find_digest` always re-reads hits from the block data, so a tampered
index cannot fake a proof. The desktop app migrates at start; older schemas stay readable in read-only mode. A
database from a newer software version is rejected.

## Consensus (v1): proof of authority
One node, one node key (authority). Only blocks with a valid signature from a key listed in genesis are valid.
**Limits:** no Byzantine fault tolerance, no fault tolerance at all. Whoever has the node key and the password can
sign a **new** alternative blockchain from any block. Against rewriting a single block, only the hash chaining then
protects. A completely re-signed branch from block N is only detected by an external backup or (later) other nodes.
Suitable for a later network: multi-authority PoA with rotation, then BFT (e.g. Tendermint-like). PoS only makes
sense with a token.

## Network
| Module | Task |
|---|---|
| `p2p.py` | protocol (HTTP/1.1 + JSON: `/p2p/info`, `/p2p/blocks?from=N`, `POST /p2p/tx`), server, SOCKS5 client, `sync`, `join` |
| `tor.py` | own Tor process: SOCKS port for outgoing connections, onion service (port 7777 → local P2P server) |
| `network.py` | lifecycle in the app, sync (fetch only) with all peers every minute, onion service only for the creator or `publish_onion`, SOCKS port for OpenTimestamps |
| `relay.py` | own pending transactions one by one to each peer: 5–60 s random pause before each send, own SOCKS credentials (own Tor circuit) per send, no v2 to peers with protocol 1 (`outdated`), stops after acceptance or a 4xx other than 429 |

A sync runs like this: `info` → compare genesis with the pinned hash → at equal height compare the tip → fetch missing
blocks in batches of 50 → each block through `Blockchain.accept_block`, i.e. exactly the same `validate_block` check
as locally (incl. ledger). Own transactions are not sent by the sync but by `relay.py`. Network I/O runs without the
write lock; only appending holds it.

Protocol 2 (from 1.12): `/p2p/info` returns `{genesis, height, tip, protocol: 2}` without the app version, responses
have no `Date` and `Server` headers, clients send `X-PrivChain-Protocol: 2`. If `protocol` is missing, the peer counts
as protocol 1 (1.8–1.11). A protocol-1 client gets 426 "Teilnehmer muss aktualisieren" (participant must update) as
soon as a block batch contains a v2 transaction. It keeps getting batches with only v1.
There is no central server; peers are entered manually.

Rules during sync:
- Every received block must have exactly the height "own height + 1", otherwise `PeerError`. A batch that adds no
  block ends the sync with `PeerError` (no endless loop).
- Every error while parsing or checking peer data (including `RecursionError`, floats, wrong types) becomes
  `PeerError`. `Network.sync_all` catches every exception per peer and records it on the peer; the background loop
  keeps running.
- Limits: block ≤ 4 MiB (`MAX_BLOCK_BYTES`, canonical JSON, `produce_block` stops before that), response of
  `/p2p/blocks` ≤ 8 MiB (at least one block), `/p2p/tx` at most 60 transactions per minute in total and 10 per Tor
  circuit (otherwise 429; the circuit ID arrives via `HiddenServiceExportCircuitID haproxy` as a PROXY line), mempool
  entries older than 24 h are dropped.
- P2P server: the Host header must be the own onion address (without port or with `:7777`) or `127.0.0.1:<port>`
  (otherwise 403), socket timeout 30 s, at most 32 simultaneous connections (otherwise 503).

Forks: with only one authority there are none, as long as the creator does not sign two different blocks at the same
height (e.g. after restoring a backup). If they do, each node keeps the block it accepted first. Since 1.12 `sync()`
detects this: equal or lower height with a different tip, or a first fetched block whose `prev_hash` is not the own
tip, gives `ForkConflict` ("Abweichende Kette …", diverging chain). The peer is marked with `conflict: true`. There is
no automatic resolution.
