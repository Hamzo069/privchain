# Sicherheitskonzept

## Sicherheitsarchitektur
| Schicht | Maßnahme |
|---|---|
| Kryptografie | nur `cryptography` (PyCA/OpenSSL). Keine Eigenbauten. Algorithmen-IDs in allen Datenformaten. |
| Hashing | SHA-256 mit Domain Separation (Tx, Block, Merkle-Blatt, Merkle-Knoten) |
| Signaturen | Ed25519: deterministisch, kein Nonce-Risiko wie bei ECDSA, nicht formbar |
| Schlüsselspeicher | Argon2id (RFC 9106: t=3, m=64 MiB, p=4) → AES-256-GCM mit AAD. Atomares Schreiben (tmp + fsync + rename), Dateirechte 0600 unter Unix |
| Schlüssel im Speicher | `SigningKey.__repr__` gibt nie Schlüsselmaterial aus. Kein Logging von Schlüsseln, Passwörtern oder Payloads. |
| Eingaben | exakte Feldsätze, Hex-Längen, Größenlimits, Typ-Registry, Float-Verbot, begrenzte KDF-Parameter (verhindert Speicher-DoS über präparierte Boxen) |
| Datenbank | parametrisierte SQL-Statements (keine Injection), atomare Blockschreibvorgänge, `synchronous=FULL`, Explorer öffnet die DB **read-only** |
| Explorer | bindet nur an loopback, Host-Header-Allowlist (DNS-Rebinding), nur GET, strikte CSP ohne Inline-Skripte, `textContent` statt `innerHTML`, kein Access-Log, keine Fehlerdetails an den Client |
| Desktop-App | eigenes Fenster (WebView2, private mode), Server nur auf zufälligem loopback-Port. Schreibaktionen nur mit 256-Bit-Sitzungstoken im Header `X-PrivChain-Token` (konstantzeitiger Vergleich). Ein eigener Header erzwingt einen CORS-Preflight, den der Server nie erlaubt, deshalb kein CSRF. Nur `application/json`, Body ≤ 64 KiB, Vorgänge serialisiert. Passwörter werden pro Aktion abgefragt und nicht im Speicher gehalten. |
| Updates | nur nach Zustimmung (Opt-in), nur HTTPS mit Zertifikatsprüfung. Ed25519-Signatur über Version + SHA-256 der Datei, öffentlicher Schlüssel fest eingebaut, nur neuere Versionen, Größenlimit 200 MB. Ohne eingebauten Schlüssel (Entwickler-Builds) findet keine Verbindung statt. |
| Backup/Restore | Backup über die SQLite-Backup-API (konsistent), kein Überschreiben. Restore validiert zuerst und behält die alte DB. |
| Integrität | `privchain validate` = SQLite `integrity_check` + vollständige kryptografische Kettenprüfung + Genesis-Pin |

### Bewusste Entscheidungen
- **SHA-256 statt SHA-3:** breiter unterstützt, hardwarebeschleunigt, keine bekannte Schwäche. SHA-3 kann über `alg` ergänzt werden.
- **Kein X25519/HKDF in v1:** Es gibt noch keinen Kanal und keinen Empfänger-Schlüsselaustausch, der es braucht.
  Kommt mit dem Netzwerk (Noise/TLS) bzw. mit Empfänger-Verschlüsselung.
- **BIP-39-Wörter ab 1.4:** bewusst ein zweiter Zugang zu den Schlüsseln. Sie werden beim Einrichten einmal angezeigt,
  mit Warnung (Papier, offline). Ableitung nach SLIP-0010, nur gehärtete Pfade, wie es Ed25519 verlangt.
- **Eigene Bitcoin-Prüfung ohne eigenen Bitcoin-Node:** zwei unabhängige Explorer müssen identische Header liefern,
  dazu Proof-of-Work über einer hohen Mindestschwierigkeit (Ziel ≤ 2^188). Eine Fälschung müsste beide TLS-Verbindungen
  kompromittieren und zusätzlich ≥ 2^68 Hashes rechnen. Ein eigener Bitcoin-Node wäre stärker, aber für einen
  Privat-PC unverhältnismäßig.
- **Schreib-API nur für die eigene App:** Der Token entsteht bei jedem App-Start neu und existiert nur im App-Fenster.
  Der Explorer aus der CLI bleibt nur lesend. Dauerhafte API-Schlüssel für fremde Programme kommen erst mit Bedarf.
- **Update-Signaturschlüssel in GitHub Actions:** bequem, aber wer das GitHub-Konto übernimmt, kann Updates signieren.
  Gegenmaßnahme: Zwei-Faktor-Anmeldung. Strenger, aber aufwendiger wäre lokales Signieren auf einem Offline-PC.
- **Kein Microsoft-Code-Signing:** kostet jährlich Geld. Folge: SmartScreen-Warnung bei der ersten Installation.
  Die Integrität der Updates sichert davon unabhängig die eigene Ed25519-Signatur.
- **Kein Plugin-Loader in v1:** Python kann Plugin-Code nicht wirksam isolieren. Ein Loader für Fremdcode wäre
  eine Hintertür. Erweiterungen sind Quellcode-Module (Tx-Typen, Konsens). Für echte Isolation ist später
  WebAssembly (z. B. wasmtime) der richtige Weg, und zwar auch für Smart Contracts.

### Schlüssel-Lebenszyklus
| Vorgang | Umsetzung |
|---|---|
| Erzeugung | Ed25519 über OpenSSL-CSPRNG |
| Speicherung | nur verschlüsselt (Wallet-Datei) |
| Backup | `privchain backup` kopiert die verschlüsselten Wallets mit |
| Recovery | `privchain restore` + Passwort, oder (ab 1.4) 24 BIP-39-Wörter → SLIP-0010-Ableitung. Die Wörter liegen verschlüsselt im Wallet und werden nur nach Passworteingabe angezeigt. |
| Rotation | Nutzer: automatisch (Einmal-Schlüssel). Passwort: `wallet change-password` (neues Salt und Nonce). Authority: erst mit Multi-Authority-Konsens möglich. |
| Widerruf | nicht in v1. Eine Kette kann nichts „vergessen“. Mit Multi-Authority kann Genesis-Governance Schlüssel entfernen. |

## Security Checklist
- [x] keine selbst erfundene Kryptografie
- [x] private Schlüssel nie im Klartext auf der Platte
- [x] keine Schlüssel oder Passwörter in Ausgaben oder Logs (`repr` geschützt, Test vorhanden)
- [x] Mindestpasswortlänge, Passwortbestätigung bei `init`
- [x] alle externen Eingaben (Transaktionen, Blöcke, verschlüsselte Boxen, URL-Parameter) validiert und begrenzt
- [x] parametrisierte SQL-Statements
- [x] Explorer: nur loopback, nur lesend, Host-Prüfung, CSP, keine externen Ressourcen
- [x] keine Telemetrie, kein Tracking, keine ausgehenden Verbindungen
- [x] Backup ohne Überschreiben, Restore nur nach Validierung
- [x] atomare Schreibvorgänge für Wallets und Blöcke
- [x] Manipulationserkennung getestet
- [x] Schreib-API nur mit Sitzungstoken, CSRF-geschützt, getestet
- [x] Updates nur mit Zustimmung, signiert, ohne Downgrade, getestet
- [ ] Zwei-Faktor-Anmeldung auf dem GitHub-Konto (Aufgabe des Nutzers)
- [ ] Festplattenverschlüsselung des Rechners (BitLocker) aktivieren: Aufgabe des Nutzers, schützt Klartext-Payloads in `chain.db`
- [ ] externes Code-Audit vor jeder Nutzung mit echten Werten

## Dependency Audit
| Paket | Zweck | Begründung |
|---|---|---|
| `cryptography` ≥ 44 | Ed25519, AES-GCM, Argon2id | Python Cryptographic Authority, OpenSSL-Backend, aktiv gepflegt, regelmäßig geprüft |
| `opentimestamps` ≥ 0.4.5 | Bitcoin-Verankerung (Referenzbibliothek des OTS-Protokolls, LGPL-3.0) | bringt `python-bitcoinlib` (nur Datenstrukturen, kein Wallet) und `pycryptodomex` (RIPEMD-160/Keccak für OTS-Operationen) mit. Netzwerkzugriff nur auf Nutzeraktion, nur zu fest eingebauten Kalendern. |
| `mnemonic` ≥ 0.21 | BIP-39-Wörter und Seed (Trezor-Referenzimplementierung, MIT) | reine Python-Bibliothek mit offiziellen Wortlisten. Die Schlüsselableitung (SLIP-0010) liegt in `crypto.py` und ist gegen die offiziellen Testvektoren geprüft. |
| Tor (Expert Bundle, nur Windows-Installer) | Onion-Services und SOCKS für das P2P-Netzwerk | wird beim Build vom Tor-Projekt geladen und **nur eingebaut, wenn die PGP-Signatur vom Tor-Browser-Entwicklerschlüssel `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` stammt**. Sonst bricht der Build ab. Unter Linux wird das System-`tor` genutzt. |
| `pywebview` (nur Desktop-App) | natives Fenster über Microsoft WebView2 | verbreitet, BSD-Lizenz. Lädt keine externen Inhalte, die App zeigt nur die lokale Seite. |
| `pyinstaller`, Inno Setup (nur Build) | .exe und Installer | laufen nur in GitHub Actions, nicht auf deinem PC |
| Standardbibliothek | sqlite3, http.server, json, hashlib, secrets, argparse | keine Fremdabhängigkeit |

Prüfung auf bekannte Schwachstellen (benötigt Internet):
```powershell
pip install pip-audit
pip-audit
```
Empfehlung: `cryptography` regelmäßig aktualisieren (`pip install -U cryptography`), weil es OpenSSL mitbringt.

## Testkonzept
| Ebene | Inhalt | Datei |
|---|---|---|
| Unit | Signaturen, Verschlüsselung, falsche Passwörter, KDF-Limits, Key-Redaction | `tests/test_crypto_wallet.py` |
| Unit | Serialisierung, Merkle-Eigenschaften, Tx-Validierung und -Manipulation | `tests/test_chain.py` |
| Netzwerk | zwei echte Nodes über loopback: Beitreten, Blöcke, Token in beide Richtungen, Weiterleitung von Transaktionen, fremde Kette, manipulierter Block, Peer-Verwaltung, Größen- und Mempool-Limits, Abbrechen; SOCKS5-Protokoll; **in CI zwei Nodes über das echte Tor-Netzwerk** | `tests/test_network.py` |
| Zertifikate | kein Klartext in der Kette, Zufallswert, veränderter Inhalt, falsche Aussteller-Adresse, Widerruf nur durch Aussteller, doppelter Widerruf, doppelte Ausstellung, Dateinamen ohne Path Traversal, Backup, CLI-Exitcodes | `tests/test_certs.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Auto-Backup | Zeitplan, Aufräumen auf 10, fremde Ordner bleiben, fehlender Zielordner, kein Ziel innerhalb des Datenordners | `tests/test_autobackup.py`, `tests/test_app.py` |
| Token | Regeln (Überziehen, fremdes Guthaben, doppelte Kürzel, unbekannter Token), Wechselgeld, Mehrfachquellen, Doppelausgabe im Mempool, **korrekt signierter Block mit ungedeckter Überweisung**, API, CLI | `tests/test_tokens.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Wiederherstellung | SLIP-0010- und BIP-39-Testvektoren, Ableitung, Altwallets, Wiederherstellung inkl. Node-Schlüssel, Altketten | `tests/test_recovery.py`, `tests/test_app.py` |
| Bitcoin-Prüfung | gültiger Header mit echter Rechenarbeit, abweichende Explorer, Ausfall, falsche Merkle-Wurzel, zu wenig Rechenarbeit; in CI echter Block 840000 | `tests/test_anchor.py` |
| PDF | Escaping, Struktur, Export ohne Path Traversal | `tests/test_report.py`, `tests/test_app.py` |
| Verankerung | Stempeln/Aktualisieren, Kalender sehen nie den Datei-Hash, Teil- und Totalausfall, keine fremden URLs, Speicherung, Export ohne Path Traversal, Backup | `tests/test_anchor.py`, `tests/test_app.py` |
| Netzwerk (nur CI) | echtes Stempeln bei den OpenTimestamps-Kalendern | `tests/test_anchor.py` (`PRIVCHAIN_NETWORK_TESTS=1`) |
| Notarisierung | Typvalidierung (keine Dateinamen), ausstehend/bestätigt, mehrfach, manipulierter Index, Migration v1→v2, CLI notarize/verify inkl. geänderter Datei, API | `tests/test_chain.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Integration | Kettenaufbau, Duplikate, fremde Authority, 6 Manipulationsarten, neu signierte Fälschung, ausgetauschte Kette, Zeitstempel, Backup, Read-only, Migrationen | `tests/test_chain.py` |
| App/Updater | Schreib-API (Ablauf, falsche Passwörter, Token, CSRF, Host), Signaturprüfung, Downgrade, manipulierte Datei, keine Verbindung ohne Schlüssel | `tests/test_app.py` |
| End-to-End | CLI `init → tx → block → validate → tamper-demo`, Explorer-API, Header, DNS-Rebinding, POST-Verbot | `tests/test_explorer_cli.py` |

Ausführen: `python -m unittest discover -s tests -t . -v`. Die Tests nutzen schwache KDF-Parameter nur für die
Geschwindigkeit, im Produktivcode gelten immer die RFC-9106-Werte.
Künftig sinnvoll: Property-based Tests (Hypothesis) für die Validierung, Fuzzing der JSON-Eingaben.
