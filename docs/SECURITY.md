# Sicherheitskonzept

## Sicherheitsarchitektur
| Schicht | Maßnahme |
|---|---|
| Kryptografie | nur `cryptography` (PyCA/OpenSSL). Keine Eigenbauten. Algorithmen-IDs in allen Datenformaten. |
| Hashing | SHA-256 mit Domain Separation (Transaktion v1/v2, Block, Merkle-Blatt, Merkle-Knoten, Zertifikat v2, Notarisierung v2) |
| Transaktionen v2 | Genesis-Hash als signiertes Feld `chain` (kein Replay auf anderen Blockchains), eigene Domäne `privchain/tx/v2`, Mit-Signaturen (`cosigners`) für Überweisungen mit mehreren Absender-Adressen. v1 bleibt gültig. |
| Signaturen | Ed25519: deterministisch, kein Nonce-Risiko wie bei ECDSA, nicht formbar |
| Schlüsselspeicher | Argon2id (RFC 9106: t=3, m=64 MiB, p=4) → AES-256-GCM mit AAD. Atomares Schreiben (tmp + fsync + rename), Dateirechte 0600 unter Unix |
| Schlüssel im Speicher | `SigningKey.__repr__` gibt nie Schlüsselmaterial aus. Kein Logging von Schlüsseln, Passwörtern oder Payloads. |
| Eingaben | exakte Feldsätze, Hex-Längen, Größenlimits, Typ-Registry, Float-Verbot, begrenzte KDF-Parameter (verhindert Speicher-DoS über präparierte Boxen). Inhalte aus der Blockchain entschlüsselt die App nur mit genau den Standard-Parametern, jede Box höchstens mit 256 MiB, geprüft bevor Argon2id läuft. Neue verschlüsselte Transaktionen v2 müssen die Standard-Parameter haben. |
| Datenbank | parametrisierte SQL-Statements (keine Injection), atomare Blockschreibvorgänge, `synchronous=FULL`, Explorer öffnet die DB **read-only** |
| Explorer | bindet nur an loopback, Host-Header-Allowlist (DNS-Rebinding), nur GET, strikte CSP ohne Inline-Skripte, `textContent` statt `innerHTML`, kein Access-Log, keine Fehlerdetails an den Client |
| Desktop-App | eigenes Fenster (WebView2, private mode), Server nur auf zufälligem loopback-Port. Schreibaktionen nur mit 256-Bit-Sitzungs-Token im Header `X-PrivChain-Token` (konstantzeitiger Vergleich). Ein eigener Header erzwingt einen CORS-Preflight, den der Server nie erlaubt, deshalb kein CSRF. Nur `application/json`, Body ≤ 64 KiB, Vorgänge serialisiert. Passwörter werden pro Aktion abgefragt und nicht im Speicher gehalten, außer im Entwicklermodus (nur Arbeitsspeicher). |
| Updates | nur nach Zustimmung (Opt-in), nur HTTPS mit Zertifikatsprüfung. Ed25519-Signatur über Version + SHA-256 der Datei, öffentlicher Schlüssel fest eingebaut, nur neuere Versionen, Größenlimit 200 MB. Ohne eingebauten Schlüssel (Entwickler-Builds) findet keine Verbindung statt. |
| Backup/Restore | Backup über die SQLite-Backup-API (konsistent), kein Überschreiben. Zuerst in `<ziel>.partial`, umbenannt erst bei Erfolg, Namenskollisionen in derselben Sekunde bekommen `-2`, `-3`. `node.json` wird unter Sperre und atomar (Temp-Datei + `os.replace`) geschrieben. Das Backup enthält auch `tor/hs` (Onion-Schlüssel, unverschlüsselt, ab 1.13). Restore (`backup.py`, App und CLI) prüft zuerst und ändert dabei nichts, benennt den bisherigen Stand in `*.before-restore-<Zeit>` um (nie löschen), rollt bei Fehlern zurück und lässt das Netzwerk aus. `tor/hs` nur aus einem Ersteller-Backup. Ein Backup einer anderen Blockchain nur nach zweiter Bestätigung. `node.json` ist zwischen App und CLI per Dateisperre geschützt. |
| Integrität | `privchain validate` und „Vollständig prüfen“ = SQLite `integrity_check` + vollständige kryptografische Prüfung der Blockchain + Genesis-Pin. Die App prüft beim Start vollständig, Leseanfragen nutzen danach das gespeicherte Ergebnis plus neue Blöcke (siehe [ARCHITECTURE.md](ARCHITECTURE.md)). |

### Bewusste Entscheidungen
- **SHA-256 statt SHA-3:** breiter unterstützt, hardwarebeschleunigt, keine bekannte Schwäche. SHA-3 kann über `alg` ergänzt werden.
- **Kein X25519/HKDF in PrivChain selbst:** Den Kanal zwischen Nodes verschlüsselt und authentifiziert Tor
  (Onion-Services). Eine zusätzliche TLS- oder Noise-Schicht gibt es bewusst nicht. Ein eigener
  Schlüsselaustausch kommt erst mit Empfänger-Verschlüsselung.
- **BIP-39-Wörter:** bewusst ein zweiter Zugang zu den Schlüsseln. Sie werden beim Einrichten einmal angezeigt,
  mit Warnung (Papier, offline). Ableitung nach SLIP-0010, nur gehärtete Pfade, wie es Ed25519 verlangt.
- **Eigene Bitcoin-Prüfung ohne eigenen Bitcoin-Node:** zwei unabhängige Explorer müssen identische Header liefern,
  dazu Proof-of-Work über einer hohen Mindestschwierigkeit (Ziel ≤ 2^188). Eine Fälschung müsste beide TLS-Verbindungen
  kompromittieren und zusätzlich ≥ 2^68 Hashes rechnen. Ein eigener Bitcoin-Node wäre stärker, aber für einen
  Privat-PC unverhältnismäßig.
- **Schreib-API der App nur mit Sitzungs-Token. Externe Apps nur mit API-Schlüssel (siehe unten).** Der Token entsteht
  bei jedem App-Start neu und existiert nur im App-Fenster. Der Explorer aus der CLI bleibt nur lesend.
- **API-Schlüssel für externe Apps:** nur Loopback, nur SHA-256 gespeichert, schreibt nur mit gemerktem
  Wallet-Passwort (Entwicklermodus), dann ohne Passwortabfrage. Mit `"bitcoin": true` löst `POST /ext/v1/notarize`
  eine Bitcoin-Verankerung aus, die OpenTimestamps-Kalender sehen dabei die IP-Adresse. Siehe THREAT_MODEL.md.
- **Entwicklermodus:** Bequemlichkeit gegen Sicherheit, bewusst als Opt-in. Passwörter bleiben ohne Zeitgrenze im
  Arbeitsspeicher, bis „Sperren“ oder App-Ende. Malware mit Benutzerrechten kann sie dort lesen. Siehe THREAT_MODEL.md.
- **Update-Signaturschlüssel in GitHub Actions:** bequem, aber wer das GitHub-Konto übernimmt, kann Updates signieren.
  Gegenmaßnahmen: Der private Schlüssel `UPDATE_SIGNING_KEY` wird nur in **einem** eigenen Signier-Job
  verwendet. Dieser lädt den fertigen Installer als Artefakt, installiert nur ein per Hash gepinntes `cryptography` und
  signiert. Der Build-Job braucht kein Secret, der öffentliche Schlüssel ist als `UPDATE_PUBKEY` in
  `privchain/updater.py` committet. Actions sind per Commit-SHA gepinnt, Build-Abhängigkeiten auf exakte Versionen.
  Dazu Zwei-Faktor-Anmeldung. Strenger, aber aufwendiger wäre lokales Signieren auf einem Offline-PC.
- **Wörter nur mit beiden Passwörtern:** Beim Ersteller wird aus den Wörtern auch der Node-Schlüssel (Authority)
  abgeleitet. `/api/words/show` verlangt deshalb dort zusätzlich das Node-Passwort (sonst HTTP 400). `user.wallet`
  enthält nur noch den SLIP-0010-Knoten `7563'/1'` (Schlüssel + Chain Code) für die Nutzerschlüssel, die Wörter liegen
  verschlüsselt in `node.wallet`. Wallets von 1.4–1.8 werden beim nächsten Anzeigen der Wörter mit beiden Passwörtern
  umgestellt (bzw. bei einer Wiederherstellung). Teilnehmer (ohne `node.wallet`) brauchen weiter nur das Wallet-Passwort.
  **Grenze:** Ältere Kopien von `user.wallet` (Backups vor 1.8.1, `*.before-recovery-*`) enthalten die Wörter weiter
  und geben mit dem alten Wallet-Passwort allein den Node-Schlüssel preis. Abhilfe: nach der Umstellung neu sichern und
  alte Kopien löschen. Vollständig hilft nur eine neue Blockchain mit neuen Wörtern.
- **P2P-Grenzen:** Block ≤ 4 MiB, Antworten ≤ 8 MiB, Host-Header-Prüfung, 30 s Socket-Timeout,
  ≤ 32 Verbindungen, ≤ 60 eingehende Transaktionen pro Minute insgesamt und ≤ 10 je Tor-Circuit, Mempool-Einträge
  verfallen nach 24 h. Antworten ohne App-Version, `Date`- und `Server`-Header. Jeder Fehler in Peer-Daten wird zu
  `PeerError` und stoppt nur den Abgleich mit diesem Peer. Details: ARCHITECTURE.md.
- **Peer-Liste unverschlüsselt:** Die Onion-Adressen der Peers stehen im Klartext in `node.json` und damit in jedem
  Backup. Verschlüsseln hieße, dass der Abgleich erst nach Eingabe des Wallet-Passworts läuft. Siehe THREAT_MODEL.md
  (Risiko 15).
- **Onion-Service nur für Ersteller oder auf Wunsch:** Teilnehmer sind standardmäßig nicht erreichbar. Damit fällt das
  Teilnehmer-Netz untereinander weg, aber ein Teilnehmer gibt keinen dauerhaft erreichbaren Dienst preis.
- **Kein Microsoft-Code-Signing:** Folge: SmartScreen-Warnung bei der ersten Installation. Die Integrität der Updates
  sichert davon unabhängig die eigene Ed25519-Signatur. Kosten und Varianten (OV, EV, Cloud-Signing):
  [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md).
- **Kein Plugin-Loader in v1:** Python kann Plugin-Code nicht wirksam isolieren. Ein Loader für Fremdcode wäre
  eine Hintertür. Erweiterungen sind Quellcode-Module (Transaktionstypen, Konsens). Für echte Isolation ist später
  WebAssembly (z. B. wasmtime) der richtige Weg, auch für Smart Contracts.

### Schlüssel-Lebenszyklus
| Vorgang | Umsetzung |
|---|---|
| Erzeugung | Ed25519 über OpenSSL-CSPRNG |
| Speicherung | nur verschlüsselt (Wallet-Datei) |
| Backup | `privchain backup` kopiert die verschlüsselten Wallets mit |
| Recovery | `privchain restore` + Passwort, oder 24 BIP-39-Wörter → SLIP-0010-Ableitung. Die Wörter liegen verschlüsselt im Wallet (beim Ersteller in `node.wallet`) und werden nur nach Passworteingabe angezeigt (beim Ersteller beide Passwörter). Die Wiederherstellung findet auch Token-Empfangs- und Wechselgeld-Adressen sowie den Aussteller-Schlüssel. |
| Rotation | Nutzer: automatisch (Einmal-Schlüssel). Passwort: `wallet change-password` (neues Salt und Nonce). Node-Schlüssel: erst mit Multi-Authority-Konsens möglich. |
| Widerruf | nicht in v1. Eine Blockchain kann nichts „vergessen“. Mit Multi-Authority kann Genesis-Governance Schlüssel entfernen. |

## Security Checklist
- [x] keine selbst erfundene Kryptografie
- [x] private Schlüssel nie im Klartext auf der Platte
- [x] keine Schlüssel oder Passwörter in Ausgaben oder Logs (`repr` geschützt, Test vorhanden)
- [x] Mindestpasswortlänge, Passwortbestätigung bei `init`
- [x] alle externen Eingaben (Transaktionen, Blöcke, verschlüsselte Boxen, URL-Parameter) validiert und begrenzt
- [x] parametrisierte SQL-Statements
- [x] Explorer: nur loopback, nur lesend, Host-Prüfung, CSP, keine externen Ressourcen
- [x] keine Telemetrie, kein Tracking, keine Verbindung ohne ausdrückliche Zustimmung: Updates (GitHub, Opt-in, sonst
  nur auf Klick „Jetzt nach Updates suchen“, User-Agent `privchain-updater`), OpenTimestamps-Kalender nur auf Klick oder
  wenn eine externe App mit API-Schlüssel `"bitcoin": true` sendet (bei eingeschaltetem Netzwerk über Tor, sonst sehen
  die Kalender die IP-Adresse), Bitcoin-Prüfung (blockstream.info, mempool.space) nur auf Klick, Tor-Netzwerk nur nach
  Einschalten
- [x] Transaktionen v2 an die Blockchain gebunden, Zertifikat-Fingerabdruck an den Aussteller-Schlüssel, Notarisierung
  mit Salt, getestet (`tests/test_txv2_112.py`)
- [x] eigene Transaktionen einzeln, mit Zufallspause und eigener Tor-Verbindung, OpenTimestamps über Tor, getestet
  (`tests/test_privacy_112.py`)
- [x] keine Namen in neuen lokalen Zertifikatskopien, „Lokale Kopie löschen“, getestet (`tests/test_certs_gdpr_112.py`)
- [x] Backup ohne Überschreiben, Restore nur nach Validierung
- [x] atomare Schreibvorgänge für Wallets und Blöcke
- [x] Manipulationserkennung getestet
- [x] Schreib-API nur mit Sitzungs-Token, CSRF-geschützt, getestet
- [x] Externe API: nur Loopback, Schlüssel nur als SHA-256 gespeichert, getestet (`tests/test_extapi.py`)
- [x] Updates nur mit Zustimmung, signiert, ohne Downgrade, getestet
- [ ] Zwei-Faktor-Anmeldung auf dem GitHub-Konto (Aufgabe des Nutzers)
- [ ] Festplattenverschlüsselung des Rechners (BitLocker) aktivieren: Aufgabe des Nutzers, schützt Klartext-Payloads in `chain.db` und die Peer-Liste in `node.json`
- [ ] Backups von vor 1.12 löschen, sobald sie nicht mehr gebraucht werden: Aufgabe des Nutzers, sie enthalten vollständige Zertifikatskopien mit Namen
- [ ] externes Code-Audit vor jeder Nutzung mit echten Werten

## Dependency Audit
| Paket | Zweck | Begründung |
|---|---|---|
| `cryptography` ≥ 44 | Ed25519, AES-GCM, Argon2id | Python Cryptographic Authority, OpenSSL-Backend, aktiv gepflegt, regelmäßig geprüft |
| `opentimestamps` ≥ 0.4.5 | Bitcoin-Verankerung (Referenzbibliothek des OTS-Protokolls, LGPL-3.0) | bringt `python-bitcoinlib` (nur Datenstrukturen, kein Wallet) und `pycryptodomex` (RIPEMD-160/Keccak für OTS-Operationen) mit. Netzwerkzugriff nur auf Nutzeraktion, nur zu fest eingebauten Kalendern. |
| `mnemonic` ≥ 0.21 | BIP-39-Wörter und Seed (Trezor-Referenzimplementierung, MIT) | reine Python-Bibliothek mit offiziellen Wortlisten. Die Schlüsselableitung (SLIP-0010) liegt in `crypto.py` und ist gegen die offiziellen Testvektoren geprüft. |
| Tor (Expert Bundle, nur Windows-Installer) | Onion-Services und SOCKS für das P2P-Netzwerk | wird beim Build vom Tor-Projekt geladen, **feste Version (`TOR_VERSION`) mit gepinntem SHA-256 (`TOR_SHA256`) in `release.yml`**, und nur eingebaut, wenn Hash **und** PGP-Signatur vom Tor-Browser-Entwicklerschlüssel `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` stimmen. Sonst bricht der Build ab. Pin anheben: [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md). Unter Linux wird das System-`tor` genutzt. |
| `pywebview` (nur Desktop-App) | natives Fenster über Microsoft WebView2 | verbreitet, BSD-Lizenz. Lädt keine externen Inhalte, die App zeigt nur die lokale Seite. |
| `jsQR.js` 1.4.0 (vendored, Apache-2.0) | QR-Codes im Explorer lesen | unveränderte Kopie von `jsqr@1.4.0/dist/jsQR.js` (npm-Integrität sha512 geprüft), liegt lokal in `privchain/static/`, kein CDN. **Festgepinnt:** SHA-256 `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859`, ein Test schlägt bei jeder Abweichung fehl. Enthält keine Netzwerkzugriffe (die einzige URL steht in einem Kommentar). Updates nur bewusst: Datei, Hash und Test zusammen ändern. |
| DejaVu Sans 2.37 (mitgeliefert, Bitstream-Vera-Lizenz mit DejaVu-Änderungen) | Schrift für PDFs (Unicode-Namen) | `privchain/fonts/DejaVuSans.ttf` und `DejaVuSans-Bold.ttf` aus dem offiziellen Release, Lizenz in `privchain/fonts/LICENSE-DejaVu.txt`. SHA-256 der Dateien fest in `report.py`, andere Dateien werden nicht gelesen. Wird nur lokal gelesen, nichts wird nachgeladen. |
| `pyinstaller`, Inno Setup (nur Build) | .exe und Installer | laufen nur in GitHub Actions, nicht auf deinem PC. Inno Setup mit fester Version und SHA-256 (`INNO_VERSION`, `INNO_SHA256`). |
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
| Unit | Serialisierung, Merkle-Eigenschaften, Validierung und Manipulation von Transaktionen | `tests/test_chain.py` |
| Netzwerk | zwei echte Nodes über loopback: Beitreten, Blöcke, Token in beide Richtungen, Weiterleitung von Transaktionen, fremde Blockchain, manipulierter Block, Peer-Verwaltung, Größen- und Mempool-Limits, Abbrechen; SOCKS5-Protokoll; **in CI zwei Nodes über das echte Tor-Netzwerk** | `tests/test_network.py` |
| Zertifikate | kein Klartext in der Blockchain, Zufallswert, veränderter Inhalt, falsche Aussteller-Adresse, Widerruf nur durch Aussteller, doppelter Widerruf, doppelte Ausstellung, Dateinamen ohne Path Traversal, Backup, CLI-Exitcodes | `tests/test_certs.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Auto-Backup | Zeitplan, Aufräumen auf 10, fremde Ordner bleiben, fehlender Zielordner, kein Ziel innerhalb des Datenordners | `tests/test_autobackup.py`, `tests/test_app.py` |
| Token | Regeln (Überziehen, fremdes Guthaben, doppelte Kürzel, unbekannter Token), Wechselgeld, Mehrfachquellen, Doppelausgabe im Mempool, **korrekt signierter Block mit ungedeckter Überweisung**, API, CLI | `tests/test_tokens.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Wiederherstellung | SLIP-0010- und BIP-39-Testvektoren, Ableitung, Altwallets, Wiederherstellung inkl. Node-Schlüssel, alte Blockchains | `tests/test_recovery.py`, `tests/test_app.py` |
| Bitcoin-Prüfung | gültiger Header mit echter Rechenarbeit, abweichende Explorer, Ausfall, falsche Merkle-Wurzel, zu wenig Rechenarbeit; in CI echter Block 840000 | `tests/test_anchor.py` |
| PDF | Escaping, Struktur, Export ohne Path Traversal | `tests/test_report.py`, `tests/test_app.py` |
| Verankerung | Stempeln/Aktualisieren, Kalender sehen nie den Datei-Hash, Teil- und Totalausfall, keine fremden URLs, Speicherung, Export ohne Path Traversal, Backup | `tests/test_anchor.py`, `tests/test_app.py` |
| Netzwerk (nur CI) | echtes Stempeln bei den OpenTimestamps-Kalendern | `tests/test_anchor.py` (`PRIVCHAIN_NETWORK_TESTS=1`) |
| Notarisierung | Typvalidierung (keine Dateinamen), ausstehend/bestätigt, mehrfach, manipulierter Index, Migration v1→v2, CLI notarize/verify inkl. geänderter Datei, API | `tests/test_chain.py`, `tests/test_app.py`, `tests/test_explorer_cli.py` |
| Integration | Aufbau der Blockchain, Duplikate, fremde Authority, 6 Manipulationsarten, neu signierte Fälschung, ausgetauschte Blockchain, Zeitstempel, Backup, Read-only, Migrationen | `tests/test_chain.py` |
| App/Updater | Schreib-API (Ablauf, falsche Passwörter, Token, CSRF, Host), Signaturprüfung, Downgrade, manipulierte Datei, keine Verbindung ohne Schlüssel | `tests/test_app.py` |
| Externe API | Schlüssel nur als SHA-256 gespeichert, Löschen und Neu-Erzeugen, falsche Schlüssel, Sitzungs-Token gilt nicht als API-Schlüssel, fremder Host-Header, CORS-Preflight, „locked“ ohne Entwicklermodus, Zertifikate und Notarisierung inkl. `bitcoin`, automatische Blöcke | `tests/test_extapi.py` |
| End-to-End | CLI `init → tx → block → validate → tamper-demo`, Explorer-API, Header, DNS-Rebinding, POST-Verbot | `tests/test_explorer_cli.py` |
| Format v2 (1.12) | Replay auf fremder Blockchain, Zertifikat-Front-Running, Notarisierung bekannter Dateien nicht auffindbar, Überweisung mit mehreren Ein- und Ausgängen (vollständige Ausgabe, Zufallsreihenfolge), jeder Erzeugungsweg ergibt v2, Blockchain aus 1.11 und gemischte v1/v2-Blockchain gültig | `tests/test_txv2_112.py` |
| P2P-Härtung (1.12) | keine Version/`Date`/`Server`, Form von `/p2p/info`, 426 für alte Clients erst ab v2-Block, abweichende Kette in beide Richtungen, Limit je Circuit, torrc mit/ohne Onion-Service, SOCKS-Authentisierung | `tests/test_p2p_hardening_112.py` |
| Privatsphäre (1.12) | Einzelversand mit Pause und eigenen SOCKS-Zugangsdaten, kein erneuter Versand nach 4xx, kein v2 an Protokoll-1-Peers, OpenTimestamps einzeln mit Pause und über Tor | `tests/test_privacy_112.py` |
| Zertifikate DSGVO (1.12) | keine Namen in `data/certs` und Backups, „Lokale Kopie löschen“ entfernt nur passende Dateien, Prüfen mit der Empfängerdatei | `tests/test_certs_gdpr_112.py` |
| KDF und Lieferkette (1.12) | 1-GiB-Box abgelehnt ohne Argon2id-Lauf, Nicht-Standard-Parameter abgelehnt; keine „latest“-Downloads, SHA-256-Pins, `--require-hashes` | `tests/test_kdf_112.py`, `tests/test_supply_chain_112.py` |
| Status (1.12) | `privchain status` zeigt den echten Netzwerkstatus, Version stimmt mit `pyproject.toml` überein | `tests/test_status_112.py` |
| Leistung (1.13) | Zustands- und Prüf-Cache, Abgleich ohne Nachspielen pro Block, Cache nach Austausch der DB-Datei, günstige Prüfungen zuerst | `tests/test_perf_113.py`, `tools/bench_sync.py` |
| Netzwerk und Beitritt (1.13) | eigenes Stopp-Signal pro Lauf, Start/Stopp unter Sperre, Dateisperre für `node.json`, Netzwerk nach fehlgeschlagenem Beitritt wieder aus, Schreibsperre bis zur Genesis-Bestätigung | `tests/test_net_113.py`, `tests/test_api_113.py` |
| Backup/Wiederherstellung (1.13) | `tor/hs` im Backup, vollständige und wiederholte Wiederherstellung, Rückrollen bei Fehlern, Onion nur aus Ersteller-Backup, andere Blockchain | `tests/test_backup_113.py`, `tests/test_api_113.py` |
| Eingaben, PDF, CLI, Oberfläche (1.13) | keine Schlüssel bei ungültiger Eingabe, Leerzeichen, Längen, Großbuchstaben-Adressen, doppelte Notarisierung, Unicode im PDF, Exit-Codes, neue Befehle, kein Überzeichnen | `tests/test_input_113.py`, `tests/test_pdf_113.py`, `tests/test_cli_113.py`, `tests/test_ui_113.py` |

Ausführen: `python -m unittest discover -s tests -t . -v`. Die Tests nutzen schwache KDF-Parameter nur für die
Geschwindigkeit, im Produktivcode gelten immer die RFC-9106-Werte.
Künftig sinnvoll: Property-based Tests (Hypothesis) für die Validierung, Fuzzing der JSON-Eingaben.
