# Architektur

## Grundsätze
1. **Ein Modul, eine Verantwortung.** Kryptografie nur in `crypto.py`, SQL nur in `storage.py`.
2. **Daten sind selbstbeschreibend.** Jedes gespeicherte Objekt trägt `version` bzw. `alg`-Felder. Neue Verfahren
   können hinzukommen, alte Daten bleiben lesbar.
3. **Deterministische Serialisierung.** Hashes und Signaturen werden über kanonisches JSON gebildet
   (sortierte Schlüssel, keine Leerzeichen, UTF-8, **keine Floats**). Gleiche Daten ergeben immer gleiche Bytes.
4. **Domain Separation.** Jeder Hash und jede Signatur hat einen Präfix (`privchain/tx/v1`,
   `privchain/block/v1`, Merkle-Blatt 0x00, Knoten 0x01). So kann eine Signatur nie in einem anderen Kontext gelten.
5. **Nur echte Erweiterungspunkte.** Dazu gehören die Transaktionstyp-Registry, das Consensus-Interface,
   der Storage-Vertrag, Migrationen und das `extra`-Feld im Header. Kein spekulativer Code für spätere Phasen.

## Datenmodell

### Transaktion
```json
{ "version": 1, "type": "data", "timestamp": 1796094276,
  "nonce": "<128 bit zufällig>", "sender": "<Ed25519 Public Key>",
  "payload": {"text": "…"}  |  {"sealed": {kdf, cipher}},
  "signature": "<Ed25519>", "id": "<SHA-256>" }
```
- `id = SHA-256("privchain/tx/v1" ‖ canonical(body))` mit `body` = alle Felder außer id/signature.
  Die ID enthält die Signatur nicht. Signatur-Malleabilität kann die ID also nicht verändern.
- `nonce` macht identische Inhalte zu verschiedenen Transaktionen und verhindert Replay (doppelte IDs werden abgelehnt).
- Zeitstempel nur in Sekunden. Millisekunden würden ein zusätzliches Fingerprinting-Signal liefern.
- Strenge Validierung: exakter Feldsatz, Hex-Längen, Größenlimit 16 KiB, Text ≤ 4096 Zeichen, KDF-Parameter begrenzt.

### Block
```json
{ "header": { "version": 1, "height": 1, "timestamp": …, "prev_hash": …, "merkle_root": …,
              "tx_count": 2, "consensus": {"type": "poa", "authority": …, "signature": …}, "extra": {} },
  "hash": "<SHA-256>", "txs": [ … ] }
```
- `hash = SHA-256("privchain/block/v1" ‖ canonical(header ohne consensus.signature))`.
- Der Konsens signiert den Hash. `extra` ist für künftige, versionierte Erweiterungen reserviert und wird mitgehasht.
- Merkle Tree mit Domain Separation. Ein ungerader Knoten wird **hochgereicht statt dupliziert**
  (vermeidet die Mehrdeutigkeit aus Bitcoin CVE-2012-2459).
- Der Genesis-Block (Höhe 0, prev_hash = 0…0) enthält in `extra` die Konsens-Engine und die Authority-Liste.

### Validierung eines Blocks (`chain.validate_block`)
Feldsatz und Version → Höhe = Vorgänger + 1 → `prev_hash` = Hash des Vorgängers →
Zeitstempel ≥ Vorgänger und ≤ jetzt + 120 s → jede Transaktion einzeln (ID, Signatur, Typ) →
keine doppelte Transaktion in der Blockchain → Merkle Root → Block-Hash neu berechnet → Konsenssignatur.
`validate_chain` macht das für jeden Block aus den **rohen gespeicherten Daten** und vergleicht zusätzlich den
Genesis-Hash mit dem in `node.json` gepinnten Wert.

## Module
| Modul | Aufgabe | Erweiterung |
|---|---|---|
| `crypto.py` | SHA-256, Ed25519, Argon2id, AES-256-GCM, CSPRNG | neue Algorithmen über neue `alg`-Werte |
| `serialize.py` | kanonisches JSON | – |
| `tx.py` | Transaktionen, Adressen, Typ-Registry | `@register_type` |
| `block.py` | Header-Hash, Merkle Root | `extra`, `BLOCK_VERSION` |
| `consensus.py` | `Consensus`-Interface, `ProofOfAuthority` | neue Klasse + `ENGINES` |
| `chain.py` | Genesis, Mempool, Blockproduktion, Validierung | – |
| `storage.py` | SQLite, Migrationen, Backup | anderer Backend mit gleichen Methoden |
| `wallet.py` | verschlüsselter Key-Store | neue Formatversion |
| `ledger.py` | Kontostände und Zertifikatsstatus, berechnet durch Nachspielen aller Blöcke | Regel je Transaktionstyp |
| `tokens.py` | Token-Operationen der Wallet, gemeinsam für App und CLI | – |
| `certs.py` | Zertifikate ausstellen, prüfen, widerrufen | – |
| `anchor.py` | optionale Bitcoin-Verankerung über OpenTimestamps | – |
| `report.py` | einseitiger PDF-Nachweis ohne zusätzliche Abhängigkeiten | – |
| `explorer.py`, `static/` | lokale Lese-API und Web-UI, Schreib-API der Desktop-App | – |
| `extapi.py` | API für externe Apps, nur auf 127.0.0.1, geschützt durch API-Schlüssel | – |
| `app.py` | Desktop-App: lokaler Server und eigenes Fenster (pywebview) | – |
| `updater.py` | signierte Opt-in-Updates über GitHub Releases | – |
| `cli.py`, `node.py` | Bedienung, Datenverzeichnis | – |

### Transaktionstypen
| Typ | Payload | Zweck |
|---|---|---|
| `data` | `{"text": …}` oder `{"sealed": …}` | freie Daten, optional verschlüsselt |
| `notary` | `{"sha256": <64 hex>}` | Existenznachweis einer Datei. Bewusst ohne Name und Größe. |
| `token_create` | `{"symbol", "name", "supply", "to"}` | Token mit fester Menge, alles an `to` |
| `transfer` | `{"token", "to", "amount"[, "change"]}` | Überweisung vom Signierer. Mit `change` wandert der Rest auf eine neue Adresse. |
| `cert_issue` | `{"digest": <64 hex>}` | Zertifikat registrieren (nur Fingerabdruck mit Zufallswert) |
| `cert_revoke` | `{"cert": <tx id>}` | Widerruf, nur durch denselben Aussteller-Schlüssel |

### Zustand (Ledger)
`ledger.py` berechnet Kontostände durch Nachspielen aller Blöcke. Gespeichert wird kein Zustand, die Blöcke sind die
einzige Wahrheit. `validate_block` wendet jeden Block auf eine Kopie des Zustands an, und nur gültige Blöcke ändern ihn.
Damit prüfen Einreichen, Blockproduktion und `validate_chain` dieselben Regeln. Abkürzung: Der Zustand wird bei jedem
Aufruf neu berechnet (O(Anzahl der Blöcke)). Ein Zwischenspeicher kommt, wenn Blockchains groß werden.

## Speicherung
SQLite mit `PRAGMA synchronous=FULL`. Blöcke werden als kanonisches JSON gespeichert. Die Tabelle `txs` ist nur
ein Index (ID → Block, Position), keine zweite Wahrheit. Ein Block wird zusammen mit seinem Index und der
Entfernung aus dem Mempool in **einer** Transaktion geschrieben. Die Blockchain lässt sich mit jedem SQLite-Werkzeug
einsehen und mit `privchain validate` unabhängig vom Webinterface prüfen. Das Schema ist über
`PRAGMA user_version` versioniert (v2: Tabelle `digests` als Index für notarisierte Hashes). `find_digest` liest
Treffer immer aus den Blockdaten nach, ein manipulierter Index kann also keinen Nachweis vortäuschen. Die Desktop-App
migriert beim Start, ältere Schemas bleiben im Nur-Lese-Modus lesbar. Eine Datenbank aus einer neueren Softwareversion wird abgelehnt.

## Konsens (v1): Proof of Authority
Ein Node, ein Node-Schlüssel (Authority). Nur Blöcke mit gültiger Signatur eines in Genesis eingetragenen Schlüssels sind gültig.
**Grenzen:** keine Byzantine Fault Tolerance, keine Ausfallsicherheit. Wer den Node-Schlüssel und das
Passwort hat, kann eine **neue** alternative Blockchain ab einem beliebigen Block signieren. Gegen das Umschreiben
eines einzelnen Blocks schützt dann nur noch die Hash-Verkettung. Ein komplett neu signierter Ast ab Block N
wird nur durch ein externes Backup oder (später) andere Nodes erkannt. Für ein späteres Netzwerk geeignet:
Multi-Authority-PoA mit Rotation, danach BFT (z. B. Tendermint-artig). PoS ergibt erst mit einem Token Sinn.

## Netzwerk
| Modul | Aufgabe |
|---|---|
| `p2p.py` | Protokoll (HTTP/1.1 + JSON: `/p2p/info`, `/p2p/blocks?from=N`, `POST /p2p/tx`), Server, SOCKS5-Client, `sync`, `join` |
| `tor.py` | eigener Tor-Prozess: SOCKS-Port für ausgehende Verbindungen, Onion-Service (Port 7777 → lokaler P2P-Server) |
| `network.py` | Lebenszyklus in der App, Abgleich mit allen Peers jede Minute |

Ablauf eines Abgleichs: `info` → Genesis mit dem gepinnten Hash vergleichen → fehlende Blöcke in Paketen zu 50 holen →
jeder Block über `Blockchain.accept_block`, also exakt dieselbe `validate_block`-Prüfung wie lokal (inkl. Ledger) →
eigene ausstehende Transaktionen an den Peer senden. Netzwerk-I/O läuft ohne die Schreibsperre, nur das Anhängen hält sie.
Es gibt keinen zentralen Server, Peers werden manuell eingetragen.

Regeln beim Abgleich:
- Jeder empfangene Block muss genau die Höhe „eigene Höhe + 1“ haben, sonst `PeerError`. Ein Paket, das keinen Block
  hinzufügt, beendet den Abgleich mit `PeerError` (keine Endlosschleife).
- Jeder Fehler beim Parsen oder Prüfen von Peer-Daten (auch `RecursionError`, Floats, falsche Typen) wird zu `PeerError`.
  `Network.sync_all` fängt jede Ausnahme pro Peer und vermerkt sie beim Peer, die Hintergrundschleife läuft weiter.
- Grenzen: Block ≤ 4 MiB (`MAX_BLOCK_BYTES`, kanonisches JSON, `produce_block` hört vorher auf), Antwort von
  `/p2p/blocks` ≤ 8 MiB (mindestens ein Block), `/p2p/tx` höchstens 60 Transaktionen pro Minute insgesamt (sonst 429),
  Mempool-Einträge älter als 24 h werden verworfen.
- P2P-Server: Host-Header muss die eigene Onion-Adresse (ohne Port oder `:7777`) oder `127.0.0.1:<port>` sein (sonst 403),
  Socket-Timeout 30 s, höchstens 32 gleichzeitige Verbindungen (sonst 503).

Forks: Bei nur einer Authority gibt es keine, solange der Ersteller nicht zwei verschiedene Blöcke gleicher Höhe
signiert. Tut er es doch, bleibt jeder Node bei dem Block, den er zuerst angenommen hat. Der abweichende Block des
Peers scheitert an `prev_hash` und der Abgleich endet mit `PeerError`. Eine eigene Fork-Erkennung oder -Auflösung
gibt es nicht. Der Fehler erscheint nur als Abgleichsfehler beim Peer.
