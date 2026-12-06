# Architektur

## Grundsätze
1. **Ein Modul, eine Verantwortung.** Kryptografie nur in `crypto.py`, SQL nur in `storage.py`.
2. **Daten sind selbstbeschreibend.** Jedes gespeicherte Objekt trägt `version` bzw. `alg`-Felder. Neue Verfahren
   können hinzukommen, alte Daten bleiben lesbar.
3. **Deterministische Serialisierung.** Hashes und Signaturen werden über kanonisches JSON gebildet
   (sortierte Schlüssel, keine Leerzeichen, UTF-8, **keine Floats**). Gleiche Daten ergeben immer gleiche Bytes.
4. **Domain Separation.** Jeder Hash und jede Signatur hat einen Präfix (`privchain/tx/v1`, `privchain/tx/v2`,
   `privchain/block/v1`, `privchain/cert/v2`, `privchain/notary/v2`, Merkle-Blatt 0x00, Knoten 0x01). So kann eine
   Signatur nie in einem anderen Kontext gelten.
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

### Transaktion v2 (ab 1.12)
```json
{ "version": 2, "chain": "<Genesis-Hash>", "type": "transfer", "timestamp": …, "nonce": …, "sender": …,
  "payload": {…}, "signature": …, "id": …, "cosigners": [{"pub": …, "sig": …}] }
```
- `id = SHA-256("privchain/tx/v2" ‖ canonical({version, chain, type, timestamp, nonce, sender, payload}))`. Signatur und
  alle Mit-Signaturen gehen über dieselben Bytes, `signature` und `cosigners` gehören nicht zur ID.
- `chain` bindet die Transaktion an eine Blockchain. `tx.validate` bleibt zustandslos. Den Vergleich mit dem
  Genesis-Hash machen `validate_block` und `Blockchain.submit` („Transaktion gehört zu einer anderen Blockchain.“).
- `cosigners` nur bei `transfer` mit mehr als einer Absender-Adresse: 1–7 Einträge, nach `pub` sortiert, ohne `sender`.
- Neue Transaktionen erzeugt die Software immer als v2 (`tx.create(..., chain=Blockchain.chain_id)`). v1 bleibt gültig,
  weil Teilnehmer mit 1.8–1.11 sie weiter schicken. Eine Blockchain darf v1- und v2-Transaktionen mischen, das
  Blockformat bleibt Version 1.
- Verschlüsselte `data`-Payloads v2 müssen genau die Standard-KDF-Parameter haben (Argon2id t=3, m=64 MiB, p=4).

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
Feldsatz und Version → Größe → Höhe = Vorgänger + 1 → `prev_hash` = Hash des Vorgängers →
Zeitstempel ≥ Vorgänger und ≤ jetzt + 120 s → Bindung der v2-Transaktionen an diese Blockchain → Merkle Root →
Block-Hash neu berechnet → Konsenssignatur → jede Transaktion einzeln (ID, Signatur, Typ) → keine doppelte
Transaktion in der Blockchain → Ledger-Regeln. Seit 1.13 kommen die günstigen Prüfungen zuerst: Ein gefälschter Block
scheitert an einer Signatur statt an bis zu tausend. Bei einem mehrfach kaputten Block kann deshalb ein anderer Fehler
gemeldet werden als vorher, angenommen wird weiterhin genau dasselbe.
`validate_chain` macht das für jeden Block aus den **rohen gespeicherten Daten** und vergleicht zusätzlich den
Genesis-Hash mit dem in `node.json` gepinnten Wert.

**Gecachte Prüfung (ab 1.13):** Leseanfragen der App (Dashboard, Nachweise, Export) nutzen `Blockchain.validation()`:
das Ergebnis der letzten vollständigen Prüfung, ergänzt um die seitdem neuen Blöcke. Schlüssel ist der echte Pfad der
Datenbank, Höhe und Tip-Hash. Vollständig geprüft wird beim App-Start (im Hintergrund), mit „Vollständig prüfen“
(`/api/validate?full=1`) und mit `privchain validate`. `integrity_check` läuft für Leseanfragen erneut, wenn sich der
Tip geändert hat, höchstens alle 10 Minuten (`storage.integrity_cached`). **Grenze:** Ein Block unterhalb des Tips, der
direkt in der Datenbank geändert wurde, fällt erst bei der nächsten vollständigen Prüfung auf.

## Module
| Modul | Aufgabe | Erweiterung |
|---|---|---|
| `crypto.py` | SHA-256, Ed25519, Argon2id, AES-256-GCM, CSPRNG | neue Algorithmen über neue `alg`-Werte |
| `serialize.py` | kanonisches JSON | – |
| `tx.py` | Transaktionen, Adressen, Typ-Registry | `@register_type` |
| `block.py` | Header-Hash, Merkle Root | `extra`, `BLOCK_VERSION` |
| `consensus.py` | `Consensus`-Interface, `ProofOfAuthority` | neue Klasse + `ENGINES` |
| `chain.py` | Genesis, Mempool, Blockproduktion, Validierung, Zustands- und Prüf-Cache | – |
| `storage.py` | SQLite, Migrationen, Backup | anderer Backend mit gleichen Methoden |
| `backup.py` | Backup prüfen (`check`) und wiederherstellen (`restore`), gemeinsam für App und CLI | – |
| `filelock.py` | Dateisperre für `node.json` zwischen App und CLI | – |
| `wallet.py` | verschlüsselter Key-Store | neue Formatversion |
| `ledger.py` | Kontostände und Zertifikatsstatus, berechnet durch Nachspielen aller Blöcke | Regel je Transaktionstyp |
| `tokens.py` | Token-Operationen der Wallet, gemeinsam für App und CLI | – |
| `certs.py` | Zertifikate ausstellen, prüfen, widerrufen | – |
| `anchor.py` | optionale Bitcoin-Verankerung über OpenTimestamps, bei eingeschaltetem Netzwerk über Tor (`TorCalendar`), „Alle aktualisieren“ einzeln mit 10–60 s Pause (`refresh_all`) | – |
| `notary.py` | Notarisierung v2 mit Salt: erzeugen, lokale Salt-Ablage `notary/<datei-hash>.json`, Suche mit bekannten oder angegebenen Salts, Nachweis-JSON (`privchain-notary-proof`) | – |
| `report.py`, `ttf.py`, `fonts/` | einseitiger PDF-Nachweis ohne zusätzliche Abhängigkeiten. Schrift DejaVu Sans als Teilmenge eingebettet (ab 1.13), die Schriftdateien werden vor dem Lesen per SHA-256 geprüft | – |
| `explorer.py`, `static/` | lokale Lese-API und Web-UI, Schreib-API der Desktop-App | – |
| `extapi.py` | API für externe Apps, nur auf 127.0.0.1, geschützt durch API-Schlüssel | – |
| `app.py` | Desktop-App: lokaler Server und eigenes Fenster (pywebview) | – |
| `updater.py` | signierte Opt-in-Updates über GitHub Releases | – |
| `cli.py`, `node.py` | Bedienung, Datenverzeichnis | – |

### Transaktionstypen
| Typ | Payload | Zweck |
|---|---|---|
| `data` | `{"text": …}` oder `{"sealed": …}` | freie Daten, optional verschlüsselt |
| `notary` | v1 `{"sha256": <64 hex>}`, v2 `{"commit": <64 hex>}` | Existenznachweis einer Datei. Bewusst ohne Name und Größe. v2: `commit = SHA-256("privchain/notary/v2" ‖ Salt(16 Byte) ‖ Datei-Hash)` |
| `token_create` | `{"symbol", "name", "supply", "to"}` | Token mit fester Menge, alles an `to` |
| `transfer` | v1 `{"token", "to", "amount"[, "change"]}`, v2 `{"token", "inputs": [{"from", "amount"}], "outputs": [{"to", "amount"}]}` | v1: Überweisung vom Signierer, mit `change` wandert der Rest auf eine neue Adresse. v2: 1–8 Eingänge, 1–8 Ausgänge, jeweils ohne Doppel und in Zufallsreihenfolge. Signierer = Eingänge (exakt). Jeder Eingang nennt seinen Betrag (0 < Betrag ≤ Guthaben der Adresse), Summe der Eingänge = Summe der Ausgänge, kein Ausgang an einen Eingang. Die Wallet gibt jede Adresse ganz aus; Fremde können eine ausstehende Überweisung nicht durch eine Zahlung an eine Eingangsadresse ungültig machen. |
| `cert_issue` | `{"digest": <64 hex>}` | Zertifikat registrieren (nur Fingerabdruck mit Salt). v2: `SHA-256("privchain/cert/v2" ‖ Aussteller-Schlüssel ‖ canonical(Inhalt))`, im Ledger je (Fingerabdruck, Aussteller-Adresse) |
| `cert_revoke` | `{"cert": <tx id>}` | Widerruf, nur durch denselben Aussteller-Schlüssel |

### Zustand (Ledger)
`ledger.py` berechnet Kontostände durch Nachspielen aller Blöcke. Gespeichert wird kein Zustand, die Blöcke sind die
einzige Wahrheit. `validate_block` wendet jeden Block auf eine Kopie des Zustands an, und nur gültige Blöcke ändern ihn.
Damit prüfen Einreichen, Blockproduktion und `validate_chain` dieselben Regeln. Seit 1.13 hält `chain.py` den Zustand
pro Datenbank im Speicher (`ChainState`, Schlüssel: echter Pfad, Höhe, Tip-Hash) und erweitert ihn Block für Block.
Neu berechnet wird er nur, wenn der gespeicherte Tip nicht mehr zur Blockchain gehört. Abgleich, Einreichen und
Blockproduktion spielen dadurch nicht mehr pro Block die ganze Blockchain nach.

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
| `network.py` | Lebenszyklus in der App, Abgleich (nur Abholen) mit allen Peers jede Minute, Onion-Service nur für Ersteller oder `publish_onion`, SOCKS-Port für OpenTimestamps |
| `relay.py` | eigene ausstehende Transaktionen einzeln an jeden Peer: 5–60 s Zufallspause vor jedem Versand, eigene SOCKS-Zugangsdaten (eigener Tor-Circuit) pro Versand, kein v2 an Peers mit Protokoll 1 (`outdated`), Ende nach Annahme oder 4xx außer 429 |

Ablauf eines Abgleichs: `info` → Genesis mit dem gepinnten Hash vergleichen → bei gleicher Höhe den Tip vergleichen →
fehlende Blöcke in Paketen zu 50 holen → jeder Block über `Blockchain.accept_block`, also exakt dieselbe
`validate_block`-Prüfung wie lokal (inkl. Ledger). Eigene Transaktionen schickt nicht der Abgleich, sondern `relay.py`.
Netzwerk-I/O läuft ohne die Schreibsperre, nur das Anhängen hält sie.

Protokoll 2 (ab 1.12): `/p2p/info` liefert `{genesis, height, tip, protocol: 2}` ohne App-Version, Antworten haben
keinen `Date`- und `Server`-Header, Clients senden `X-PrivChain-Protocol: 2`. Fehlt `protocol`, gilt der Peer als
Protokoll 1 (1.8–1.11). Ein Client mit Protokoll 1 bekommt 426 „Teilnehmer muss aktualisieren“, sobald ein Blockpaket
eine Transaktion v2 enthält. Pakete nur mit v1 bekommt er weiter.
Es gibt keinen zentralen Server, Peers werden manuell eingetragen.

Regeln beim Abgleich:
- Jeder empfangene Block muss genau die Höhe „eigene Höhe + 1“ haben, sonst `PeerError`. Ein Paket, das keinen Block
  hinzufügt, beendet den Abgleich mit `PeerError` (keine Endlosschleife).
- Jeder Fehler beim Parsen oder Prüfen von Peer-Daten (auch `RecursionError`, Floats, falsche Typen) wird zu `PeerError`.
  `Network.sync_all` fängt jede Ausnahme pro Peer und vermerkt sie beim Peer, die Hintergrundschleife läuft weiter.
- Grenzen: Block ≤ 4 MiB (`MAX_BLOCK_BYTES`, kanonisches JSON, `produce_block` hört vorher auf), Antwort von
  `/p2p/blocks` ≤ 8 MiB (mindestens ein Block), `/p2p/tx` höchstens 60 Transaktionen pro Minute insgesamt und 10 je
  Tor-Circuit (sonst 429; die Circuit-ID kommt über `HiddenServiceExportCircuitID haproxy` als PROXY-Zeile),
  Mempool-Einträge älter als 24 h werden verworfen.
- P2P-Server: Host-Header muss die eigene Onion-Adresse (ohne Port oder `:7777`) oder `127.0.0.1:<port>` sein (sonst 403),
  Socket-Timeout 30 s, höchstens 32 gleichzeitige Verbindungen (sonst 503).

Forks: Bei nur einer Authority gibt es keine, solange der Ersteller nicht zwei verschiedene Blöcke gleicher Höhe
signiert (z. B. nach dem Zurückspielen eines Backups). Tut er es doch, bleibt jeder Node bei dem Block, den er zuerst
angenommen hat. Seit 1.12 erkennt `sync()` das: gleiche oder niedrigere Höhe mit anderem Tip, oder ein erster
geholter Block, dessen `prev_hash` nicht der eigene Tip ist, ergibt `ForkConflict` („Abweichende Kette …“). Der Peer
wird mit `conflict: true` markiert. Eine automatische Auflösung gibt es nicht.
