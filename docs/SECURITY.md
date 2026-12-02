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
| Backup/Restore | Backup über die SQLite-Backup-API (konsistent), kein Überschreiben. Ab 1.8.1 zuerst in `<ziel>.partial`, umbenannt erst bei Erfolg, Namenskollisionen in derselben Sekunde bekommen `-2`, `-3`. `node.json` wird unter Sperre und atomar (Temp-Datei + `os.replace`) geschrieben. Restore validiert zuerst und behält die alte DB. |
| Integrität | `privchain validate` = SQLite `integrity_check` + vollständige kryptografische Kettenprüfung + Genesis-Pin |

### Bewusste Entscheidungen
- **SHA-256 statt SHA-3:** breiter unterstützt, hardwarebeschleunigt, keine bekannte Schwäche. SHA-3 kann über `alg` ergänzt werden.
- **Kein X25519/HKDF in PrivChain selbst:** Den Kanal zwischen Nodes verschlüsselt und authentifiziert Tor
  (Onion-Services, ab 1.8). Eine zusätzliche TLS- oder Noise-Schicht gibt es bewusst nicht. Ein eigener
  Schlüsselaustausch kommt erst mit Empfänger-Verschlüsselung.
- **BIP-39-Wörter ab 1.4:** bewusst ein zweiter Zugang zu den Schlüsseln. Sie werden beim Einrichten einmal angezeigt,
  mit Warnung (Papier, offline). Ableitung nach SLIP-0010, nur gehärtete Pfade, wie es Ed25519 verlangt.
- **Eigene Bitcoin-Prüfung ohne eigenen Bitcoin-Node:** zwei unabhängige Explorer müssen identische Header liefern,
  dazu Proof-of-Work über einer hohen Mindestschwierigkeit (Ziel ≤ 2^188). Eine Fälschung müsste beide TLS-Verbindungen
  kompromittieren und zusätzlich ≥ 2^68 Hashes rechnen. Ein eigener Bitcoin-Node wäre stärker, aber für einen
  Privat-PC unverhältnismäßig.
- **Schreib-API nur für die eigene App:** Der Token entsteht bei jedem App-Start neu und existiert nur im App-Fenster.
  Der Explorer aus der CLI bleibt nur lesend.
- **API-Schlüssel für externe Apps (ab 1.10):** nur Loopback, nur SHA-256 gespeichert, schreibt nur mit gemerktem
  Wallet-Passwort (Entwicklermodus). Siehe THREAT_MODEL.md.
- **Entwicklermodus (ab 1.9):** Bequemlichkeit gegen Sicherheit, bewusst als Opt-in. Siehe THREAT_MODEL.md.
- **Update-Signaturschlüssel in GitHub Actions:** bequem, aber wer das GitHub-Konto übernimmt, kann Updates signieren.
  Gegenmaßnahmen (ab 1.8.1): Der private Schlüssel `UPDATE_SIGNING_KEY` wird nur in **einem** eigenen Signier-Job
  verwendet. Dieser lädt den fertigen Installer als Artefakt, installiert nur ein per Hash gepinntes `cryptography` und
  signiert. Der Build-Job braucht kein Secret, der öffentliche Schlüssel ist als `UPDATE_PUBKEY` in
  `privchain/updater.py` committet. Actions sind per Commit-SHA gepinnt, Build-Abhängigkeiten auf exakte Versionen.
  Dazu Zwei-Faktor-Anmeldung. Strenger, aber aufwendiger wäre lokales Signieren auf einem Offline-PC.
- **Wörter nur mit beiden Passwörtern (ab 1.8.1):** Beim Ersteller wird aus den Wörtern auch der Block-Schlüssel
  abgeleitet. `/api/words/show` verlangt deshalb dort zusätzlich das Node-Passwort (sonst HTTP 400). `user.wallet`
  enthält nur noch den SLIP-0010-Knoten `7563'/1'` (Schlüssel + Chain Code) für die Nutzerschlüssel, die Wörter liegen
  verschlüsselt in `node.wallet`. Wallets von 1.4–1.8 werden beim nächsten Anzeigen der Wörter mit beiden Passwörtern
  umgestellt (bzw. bei einer Wiederherstellung). Teilnehmer (ohne `node.wallet`) brauchen weiter nur das Wallet-Passwort.
  **Grenze:** Ältere Kopien von `user.wallet` (Backups vor 1.8.1, `*.before-recovery-*`) enthalten die Wörter weiter
  und geben mit dem alten Wallet-Passwort allein den Block-Schlüssel preis. Abhilfe: nach der Umstellung neu sichern und
  alte Kopien löschen. Vollständig hilft nur eine neue Kette mit neuen Wörtern.
- **P2P-Grenzen (ab 1.8.1):** Block ≤ 4 MiB, Antworten ≤ 8 MiB, Host-Header-Prüfung, 30 s Socket-Timeout,
  ≤ 32 Verbindungen, ≤ 60 eingehende Transaktionen pro Minute, Mempool-Einträge verfallen nach 24 h. Jeder Fehler in
  Peer-Daten wird zu `PeerError` und stoppt nur den Abgleich mit diesem Peer. Details: ARCHITECTURE.md.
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
| Recovery | `privchain restore` + Passwort, oder (ab 1.4) 24 BIP-39-Wörter → SLIP-0010-Ableitung. Die Wörter liegen verschlüsselt im Wallet (beim Ersteller ab 1.8.1 in `node.wallet`) und werden nur nach Passworteingabe angezeigt (beim Ersteller beide Passwörter). Die Wiederherstellung findet auch Token-Empfangs- und Wechselgeld-Adressen sowie den Aussteller-Schlüssel. |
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
- [x] keine Telemetrie, kein Tracking, keine Verbindung ohne ausdrückliche Zustimmung: Updates (GitHub, Opt-in),
  OpenTimestamps-Kalender und Bitcoin-Prüfung (blockstream.info, mempool.space) nur auf Klick, Tor-Netzwerk nur nach Einschalten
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
| `jsQR.js` 1.4.0 (vendored, Apache-2.0) | QR-Codes im Explorer lesen | unveränderte Kopie von `jsqr@1.4.0/dist/jsQR.js` (npm-Integrität sha512 geprüft), liegt lokal in `privchain/static/`, kein CDN. **Festgepinnt:** SHA-256 `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859`, ein Test schlägt bei jeder Abweichung fehl. Enthält keine Netzwerkzugriffe (die einzige URL steht in einem Kommentar). Updates nur bewusst: Datei, Hash und Test zusammen ändern. |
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
