# PrivChain

Private, local-first Blockchain als Lern- und Entwicklungsplattform. Sie läuft lokal auf deinem PC, ohne
Kryptowährung, Telemetrie oder Cloud-Dienste. Ins Internet geht sie nur, wenn du es ausdrücklich erlaubst oder
eine externe App mit deinem API-Schlüssel eine Bitcoin-Verankerung anfordert
(siehe [Sicherheit und Privatsphäre](#sicherheit-und-privatsphäre)). Was sich je Version geändert hat: [CHANGELOG.md](CHANGELOG.md).

**Was PrivChain kann:**

- **Grundlagen:** Genesis-Block, Blöcke, signierte Transaktionen, Merkle Trees, Hash-Verkettung
- **Proof-of-Authority-Konsens:** der lokale Node-Schlüssel (Authority) signiert jeden Block, kein energieintensives PoW
- **Validierung:** prüft die ganze Blockchain und erkennt jede Manipulation (inkl. `tamper-demo`)
- **Wallets:** verschlüsselt (Argon2id + AES-256-GCM), neue Einmal-Adresse pro Transaktion
- **Verschlüsselte Inhalte:** Transaktionsinhalte optional mit Passphrase verschlüsselt
- **Speicher:** SQLite mit Migrationen, Backup, geprüfter Wiederherstellung (auch in der App) und Integritätsprüfung
- **Web-Explorer:** lokal und nur lesend (Dashboard, Block- und Transaktionsansicht)
- **Datei-Notarisierung:** Fingerabdruck (SHA-256) einer Datei speichern und später prüfen, ob sie unverändert ist
- **Bitcoin-Verankerung (OpenTimestamps, optional):** macht den Zeitpunkt auch gegenüber Dritten nachweisbar
- **Eigene Bitcoin-Prüfung:** Blockheader von zwei unabhängigen Explorern, Proof-of-Work und Merkle-Wurzel werden lokal geprüft
- **Nachweis als PDF:** einseitiger Bericht mit Fingerabdruck, Notarisierung, Bitcoin-Block und Prüfanleitung
- **Wiederherstellungswörter (BIP-39, 24 Wörter):** Schlüssel lassen sich ohne Wallet-Datei wiederherstellen
- **Automatisches Backup:** täglich in einen Ordner deiner Wahl (z. B. USB-Stick), die neuesten 10 bleiben
- **Netzwerk über Tor:** andere treten deiner Blockchain bei, erhalten deine Blöcke und schicken dir Transaktionen
- **Zertifikate:** signierte, prüfbare und widerrufbare Bescheinigungen, in der Blockchain steht nur ein Fingerabdruck
- **Eigene Token (Lernwährung):** erstellen, empfangen, senden, Kontostände, die Blockchain verhindert Überziehen und Doppelausgaben
- **Externe Apps:** Programme auf demselben PC stellen mit einem API-Schlüssel Zertifikate aus und notarisieren Dateien

**Noch nicht implementiert** (bewusst, siehe [Roadmap](#roadmap)): mehrere Block-Ersteller (Authorities),
Smart Contracts, Plugin-Loader, Zero-Knowledge-Proofs.

---

## Desktop-App (Windows)

Die einfachste Variante ohne Python und PowerShell:

1. Unter **Releases** auf GitHub die Datei `PrivChain-Setup-<version>.exe` herunterladen.
2. Doppelklicken. Windows zeigt beim ersten Mal ggf. „Der Computer wurde durch Windows geschützt“, weil die
   App kein kostenpflichtiges Microsoft-Code-Zertifikat hat. Dann: **Weitere Informationen → Trotzdem ausführen**.
3. Die Installation braucht keine Administratorrechte. Danach startest du die App über die Desktop-Verknüpfung „PrivChain“.
4. Beim ersten Start legst du zwei Passwörter fest. Danach erledigst du alles im Fenster: Transaktionen,
   Blöcke, Entschlüsseln, Backup, Einstellungen.

**Prüfung der Blockchain:** Beim Start prüft die App alle Blöcke und die Datenbank einmal vollständig. Danach zeigt
das Dashboard das gespeicherte Ergebnis und prüft nur neue Blöcke, daneben steht „Zuletzt vollständig geprüft: …“.
**Vollständig prüfen** auf dem Dashboard prüft sofort jeden Block und die ganze Datenbank, wie `privchain validate`.

**Wo liegen die Daten?** In `%LOCALAPPDATA%\PrivChain\data`, Backups in `%LOCALAPPDATA%\PrivChain\backups`.
Updates und Deinstallation fassen diese Ordner nicht an.

**Bestehende Blockchain aus der PowerShell-Variante übernehmen:** *vor* der Einrichtung in der App (App einmal
schließen) in PowerShell:
```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\PrivChain\data"
Copy-Item "C:\Pfad\zu\privchain-data\*" "$env:LOCALAPPDATA\PrivChain\data\"
```

### Automatische Updates
- Beim ersten Start fragt die App, ob sie bei GitHub nach Updates suchen darf. Ohne Zustimmung gibt es **keine** automatische
  Verbindung. Der Knopf „Jetzt nach Updates suchen“ in den Einstellungen fragt GitHub auch ohne Zustimmung, aber nur auf deinen Klick.
- Gibt es eine neue Version, zeigt die App einen Hinweis. Installiert wird erst nach deinem Klick.
- Jedes Update ist mit einem Ed25519-Schlüssel signiert. Die App installiert nur Dateien, deren Signatur zum
  eingebauten öffentlichen Schlüssel passt, und nur neuere Versionen.
- Was GitHub sieht: deine IP-Adresse und den User-Agent `privchain-updater`, an dem GitHub PrivChain erkennt. Sonst wird nichts übertragen.
- **Mit Netzwerk erst den Ersteller aktualisieren** (ab 1.12): Siehe [Update auf 1.12](#update-auf-112-reihenfolge).

### Neue Version veröffentlichen (für Entwickler)
Einmalig:
1. `python tools/make_update_key.py` auf deinem PC ausführen. Den privaten Schlüssel als GitHub-Secret
   `UPDATE_SIGNING_KEY` speichern (Repository → Settings → Secrets and variables → Actions) und zusätzlich im
   Passwortmanager. **Geht er verloren, bekommen installierte Apps keine automatischen Updates mehr.**
   Den öffentlichen Schlüssel als `UPDATE_PUBKEY` in `privchain/updater.py` eintragen und committen.
   Der private Schlüssel wird nur in einem eigenen Signier-Job verwendet, der den fertigen Installer signiert.
2. Auf dem GitHub-Konto Zwei-Faktor-Anmeldung aktivieren. Wer das Konto übernimmt, kann Updates signieren.

Pro Release: Version in `pyproject.toml` **und** `privchain/__init__.py` erhöhen (z. B. 1.1.0 → 1.2.0) und auf
`main` pushen. Gibt es für diese Version noch kein Release, testet GitHub Actions automatisch, baut `PrivChain.exe`,
erstellt den Installer, signiert ihn und veröffentlicht das Release mit dem Tag `v<version>`. Pushes ohne
Versionsänderung lösen kein Release aus. Manuell: Actions → release → „Run workflow“.

## Voraussetzungen

- Windows 11 (oder Linux/macOS)
- Python **3.11 oder neuer** (`py --version` in PowerShell). Download: python.org, beim Setup „Add to PATH“ anhaken.
- Abhängigkeiten (werden automatisch installiert): [`cryptography`](https://cryptography.io) ≥ 44 (OpenSSL-basiert),
  `opentimestamps` (Bitcoin-Verankerung), `mnemonic` (Wiederherstellungswörter). Für die Desktop-App aus dem
  Quellcode zusätzlich `pywebview`. Für das Netzwerk brauchst du `tor` (im Windows-Installer schon enthalten,
  unter Linux das System-Paket `tor`). Details: [docs/SECURITY.md](docs/SECURITY.md#dependency-audit).
- Mitgeliefert (Drittanbieter-Datei): `privchain/static/jsQR.js` (QR-Code-Scanner im Browser, jsQR 1.4.0 von cozmo,
  Apache-2.0, Lizenztext in `privchain/static/jsQR.LICENSE.txt`).
- Mitgeliefert (Drittanbieter-Dateien): `privchain/fonts/DejaVuSans.ttf` und `DejaVuSans-Bold.ttf` (Schrift für die
  PDFs, DejaVu Fonts 2.37, Bitstream-Vera-Lizenz mit DejaVu-Änderungen, Lizenztext in
  `privchain/fonts/LICENSE-DejaVu.txt`). Nur die benötigten Zeichen werden in jedes PDF eingebettet.

## Installation (Windows PowerShell)

```powershell
cd C:\Pfad\zu\privchain
py -m venv .venv
.\.venv\Scripts\Activate.ps1      # bei Fehler: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -e .
```

Die virtuelle Umgebung `.venv` hält alles im Projektordner, dein System-Python bleibt unverändert.
Deinstallation: den Ordner löschen.

## Start in 5 Befehlen

```powershell
privchain init                                   # Schlüssel + Genesis-Block (fragt 2 Passwörter)
privchain tx add --text "Meine erste Transaktion"  # signieren, in den Mempool
privchain block create                           # Block erzeugen (Node-Passwort)
privchain validate                               # gesamte Blockchain prüfen
privchain explorer                               # http://127.0.0.1:8765/ im Browser öffnen
```

Statt `privchain` geht immer auch `python -m privchain`.

## Nutzung

| Befehl | Zweck |
|---|---|
| `privchain init` | Datenverzeichnis anlegen: Node-Schlüssel, Wallet, Genesis-Block |
| `privchain status` | Höhe, Anzahl Transaktionen, Genesis, letzter Block, DB-Info, Netzwerk (an/aus, Anzahl Peers, Onion-Adresse veröffentlicht oder nicht) |
| `privchain tx add --text "…"` / `--file datei.txt` | Datentransaktion erstellen (neue Einmal-Adresse) |
| `privchain tx add --text "…" --encrypt` | Inhalt mit Passphrase verschlüsseln |
| `privchain tx add --text "…" --from-address pc1…` | bewusst eine bestehende Adresse wiederverwenden |
| `privchain tx show <id> [--decrypt]` | Transaktion anzeigen, ggf. entschlüsseln |
| `privchain notarize <datei> [--again]` | Fingerabdruck einer Datei mit zufälligem Salt als Transaktion speichern (kein Name, keine Größe). Gibt den Salt aus. Ist die Datei schon notarisiert, verweigert der Befehl, außer mit `--again`. |
| `privchain anchor <datei>` | Fingerabdruck über OpenTimestamps in Bitcoin verankern (**Netzwerk**, direkt, nur auf Befehl). Verweigert, solange das Netzwerk eingeschaltet ist. |
| `privchain anchor-update` | fertige Bitcoin-Nachweise abholen (**Netzwerk**, direkt, einzeln mit Pausen). Verweigert, solange das Netzwerk eingeschaltet ist: dann in der App aktualisieren (über Tor). Nachweise liegen in `privchain-data/ots/`. |
| `privchain verify <datei> [--salt <hex>]` | prüfen, ob/wann die Datei notarisiert wurde und unverändert ist (Exit 0 = ja, 3 = nein). `--salt` aus dem Nachweis braucht es nur für Notarisierungen von einem anderen Node. |
| `privchain block create` | ausstehende Transaktionen in einen neuen Block aufnehmen |
| `privchain block show <höhe\|hash>` | Block als JSON |
| `privchain validate` | Blockchain + Datenbank vollständig prüfen (Exit-Code 0 = gültig, 2 = ungültig) |
| `privchain tamper-demo` | manipuliert eine **Kopie** der Blockchain und zeigt die Erkennung |
| `privchain backup [ziel]` | Blockchain, verschlüsselte Wallets, node.json, Nachweise, Zertifikate und Onion-Schlüssel sichern ([was genau](#backup-und-wiederherstellung)). Ohne Ziel: `<datenordner>/backups/privchain-backup-JJJJMMTT-HHMMSS`. Danach auf einen USB-Stick o. Ä. kopieren. |
| `privchain restore <ordner> [--yes] [--onion\|--no-onion] [--other-chain]` | Backup prüfen, anzeigen, nach Rückfrage wiederherstellen ([Ablauf](#backup-und-wiederherstellung)). `--yes` ohne Rückfrage, `--onion`/`--no-onion` Onion-Adresse übernehmen oder nicht, `--other-chain` erlaubt ein Backup einer anderen Blockchain ohne zweite Rückfrage. |
| `privchain cert issue --issuer … --title … --holder … [--details …] [--out ordner]` | Zertifikat ausstellen. Schreibt `.json` und `.pdf` für den Empfänger (Standard: aktueller Ordner). Danach `privchain block create`. |
| `privchain cert revoke <tx>` | eigenes Zertifikat widerrufen. Danach `privchain block create`. |
| `privchain cert verify <datei>.json` | Zertifikat prüfen (Exit 0 gültig, 3 unbekannt, 4 widerrufen) |
| `privchain wallet list` / `new-address` / `change-password [--node]` | Wallet-Verwaltung |
| `privchain wallet words show` | Wiederherstellungswörter anzeigen (Wallet-Passwort, beim Ersteller zusätzlich das Node-Passwort) |
| `privchain explorer [--port 8765]` | Web-Explorer, nur auf 127.0.0.1, nur lesend |
| `privchain-app` | Desktop-App aus dem Quellcode starten (`pip install -e ".[app]"`) |

### Exit-Codes

| Code | Bedeutung |
|---|---|
| 0 | OK |
| 1 | Fehler: Eingabe, Datei, Netzwerk, Datenbank, falsches Passwort, abgelehnte Rückfrage. Die Meldung steht nach `Fehler:` auf stderr. |
| 2 | Aufruf falsch (Befehl oder Optionen) – und bei `validate`/`verify`: Blockchain **ungültig** (bleibt aus Kompatibilität mit bestehenden Skripten so) |
| 3 | nicht gefunden: `verify` Datei nicht notarisiert, `cert verify` Zertifikat unbekannt |
| 4 | `cert verify`: Zertifikat widerrufen |
| 70 | interner Fehler. Mit `PRIVCHAIN_DEBUG=1` erscheint die vollständige Meldung. |
| 130 | abgebrochen (Strg+C) |

Die Tabelle zeigt auch `privchain --help`.

## Konfiguration

| Einstellung | Standard | Beschreibung |
|---|---|---|
| `--data-dir` / `PRIVCHAIN_DATA` | `.\privchain-data` | Datenverzeichnis |
| `PRIVCHAIN_NODE_PASSWORD` | – | Node-Passwort für Skripte (sonst interaktive Abfrage) |
| `PRIVCHAIN_WALLET_PASSWORD` | – | Wallet-Passwort für Skripte |

Die Passwort-Variablen sind nur für Skripte gedacht: Andere Prozesse desselben Benutzers können sie lesen.
Im Alltag gibst du die Passwörter interaktiv ein.

Inhalt des Datenverzeichnisses:

| Datei | Inhalt | Schutz |
|---|---|---|
| `chain.db` | Blockchain (SQLite) | Integrität durch Hashes und Signaturen |
| `node.wallet` | Node-Schlüssel (signiert Blöcke) | Argon2id + AES-256-GCM |
| `user.wallet` | deine Transaktionsschlüssel | Argon2id + AES-256-GCM, **auch Adressen verschlüsselt** |
| `node.json` | gepinnter Genesis-Hash, Einstellungen, Peers (Onion-Adressen **im Klartext**) | erkennt eine komplett ausgetauschte Blockchain. Wer die Datei sieht, sieht, mit welchen Nodes du sprichst. |
| `ots/` | Bitcoin-Nachweise | nicht geheim, aber nötig zum Prüfen |
| `notary/` | Salts deiner Notarisierungen | nötig, damit die App Notarisierungen allein über die Datei findet |
| `certs/` | ab 1.12 nur Titel, Datum und Transaktion deiner Zertifikate (ältere Einträge: vollständige Kopie mit Namen) | nötig zum Widerrufen |
| `tor/` | Schlüssel deiner `.onion`-Adresse | Dateirechte des Benutzerkontos |

## Architektur (Kurzfassung)

```
cli.py ──► chain.py (Blockchain-Engine) ──► storage.py (SQLite, austauschbar)
  │           │  ├─► block.py   (Header, Merkle Tree, Block-Hash)
  │           │  ├─► tx.py      (Transaktionen, Typ-Registry)
  │           │  ├─► ledger.py  (Kontostände und Zertifikate, aus allen Blöcken neu berechnet)
  │           │  └─► consensus.py (Consensus-Interface, PoA)
  │           └────► crypto.py  (einziges Modul mit Kryptografie)
  ├─► wallet.py (verschlüsselter Key-Store)
  └─► explorer.py + static/ (nur lesend, nur localhost)
```

Weitere Module:
- `tokens.py`, `certs.py`: Token senden und empfangen, Zertifikate ausstellen, prüfen und widerrufen
- `anchor.py`: optionale Bitcoin-Verankerung über OpenTimestamps
- `report.py`: einseitiger PDF-Nachweis, ohne zusätzliche Abhängigkeiten
- `app.py`: Desktop-App, lokaler Server plus eigenes Fenster (pywebview)
- `extapi.py`: Schnittstelle für externe Apps, nur auf 127.0.0.1, geschützt durch API-Schlüssel
- `updater.py`: signierte Opt-in-Updates über GitHub Releases
- `network.py`, `p2p.py`, `tor.py`: Netzwerk über Tor

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Erweitern:
- **Neuer Transaktionstyp:** in `tx.py` eine Funktion mit `@register_type("name")` anlegen, die den Payload validiert.
- **Neuer Konsens:** Klasse mit `describe/sign/verify` von `Consensus` ableiten und in `ENGINES` eintragen.
- **Schemaänderung:** neuen SQL-String an `MIGRATIONS` anhängen (bestehende nie ändern).

## Sicherheit und Privatsphäre

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): Angreifer, Schutzziele, **Grenzen der Anonymität**
- [docs/SECURITY.md](docs/SECURITY.md): Sicherheitsarchitektur, Checkliste, Dependency-Audit, Testkonzept
- [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md): gepinnte Build-Abhängigkeiten (Tor, Inno Setup, Python-Pakete), Pins anheben, Code-Signing

Kurz: Keine Telemetrie, keine Logs von Anfragen, **keine Verbindung ohne deine ausdrückliche Zustimmung**.
Ins Internet geht PrivChain nur in diesen Fällen:

| Wofür | Wohin | Wann |
|---|---|---|
| Updates | GitHub (api.github.com, github.com), User-Agent `privchain-updater` | automatisch nur, wenn du beim ersten Start zugestimmt hast; sonst nur auf Klick „Jetzt nach Updates suchen“ |
| Bitcoin-Verankerung | drei OpenTimestamps-Kalender | auf Klick „Mit Bitcoin verankern“ / „Nachweis aktualisieren“ / „Alle aktualisieren“, oder wenn eine externe App mit deinem API-Schlüssel `POST /ext/v1/notarize` mit `"bitcoin": true` sendet. Bei eingeschaltetem Netzwerk über Tor (ist Tor nicht bereit: Fehlermeldung, keine direkte Verbindung), sonst direkt: Dann sehen die Kalender deine IP-Adresse. |
| Bitcoin-Prüfung | blockstream.info und mempool.space | nur auf Klick „Mit Bitcoin prüfen“ |
| Netzwerk | Tor-Netzwerk (Peers nur als `.onion`) | nur wenn du **Netzwerk aktivieren** einschaltest |

Private Schlüssel liegen nie unverschlüsselt auf der Platte und erscheinen nie in Logs. Jede Transaktion nutzt standardmäßig einen
neuen Schlüssel. **Die Blockchain ist pseudonym, nicht anonym:** Klartext-Inhalte sind für jeden lesbar,
der die Datenbank hat.

## Entwicklung und Tests

```powershell
python -m unittest discover -s tests -t . -v
```

136 Tests, davon 3 Netzwerktests gegen echte OpenTimestamps-Server, Bitcoin-Explorer und das Tor-Netzwerk, die nur in
GitHub Actions laufen. Sie decken ab: Kryptografie, Wallet (falsches Passwort, Manipulation, Passwortwechsel),
Serialisierung, Merkle Tree (inkl. CVE-2012-2459), Transaktionsvalidierung, Blockchain,
sechs Arten von Manipulation, neu signierte Fälschung, ausgetauschte Blockchain, Backup/Restore,
Migrationen, die CLI und die Explorer-API inkl. Sicherheitsheadern, Host-Prüfung und Nur-Lese-Modus,
die Schreib-API der App (Sitzungs-Token, CSRF, falsche Passwörter), die API für externe Apps (`tests/test_extapi.py`)
und den Updater (Signatur, Downgrade, manipulierte Datei).

Notarisierung: in der App unter **Dateien** eine Datei wählen oder hineinziehen. Der Fingerabdruck wird im
App-Fenster berechnet, die Datei verlässt den PC nicht. Die Notarisierung in der eigenen Blockchain beweist dir selbst,
dass die Datei unverändert ist. Gegenüber Dritten nicht, denn wer allein eine Blockchain betreibt, könnte eine neue
Blockchain mit zurückdatierten Zeiten bauen.

**Bitcoin-Verankerung:** Nach Klick auf „Mit Bitcoin verankern“ wird ein mit Zufallszahl verschleierter Wert an drei
öffentliche OpenTimestamps-Kalender geschickt (nicht die Datei, nicht ihr Fingerabdruck). Nach meist 1–12 Stunden
liefert „Nachweis aktualisieren“ die Bitcoin-Bestätigung. „Nachweis-Datei speichern“ legt eine `.ots`-Datei unter
`Dokumente\PrivChain Nachweise` ab. Mit ihr und dem Original kann **jeder** den Zeitpunkt unabhängig prüfen,
z. B. auf opentimestamps.org. Zusätzlich kann PrivChain den Bitcoin-Block selbst prüfen (siehe nächster Absatz).

**Mit Bitcoin prüfen** (nur auf Klick): PrivChain holt den Blockheader bei blockstream.info **und**
mempool.space, verlangt identische Antworten, prüft Blockhash, Proof-of-Work (Mindestschwierigkeit) und dass die
Merkle-Wurzel zum Nachweis passt. Die Explorer sehen deine IP-Adresse und die Blocknummer.

**Nachweis speichern (PDF)** legt `<Dateiname> - Nachweis.pdf` und, falls verankert, `<Dateiname>.ots` unter
`Dokumente\PrivChain Nachweise` ab. Der Dateiname steht nur in diesen lokalen Dateien, nirgends sonst.

## Automatisches Backup

**Einstellungen → Automatisches Backup → Zielordner**, z. B. `E:\PrivChain-Backups` (der Ordner muss existieren).
Solange die App läuft, prüft sie stündlich, ob das letzte Backup älter als 24 Stunden ist, und sichert dann Blockchain,
verschlüsselte Wallets, Nachweise und `node.json` in einen neuen Ordner `privchain-backup-JJJJMMTT-HHMMSS`.
Die neuesten 10 bleiben, ältere löscht die App. Gelöscht werden nur Ordner mit genau diesem Namensmuster.
Ist der Ordner nicht erreichbar (z. B. USB-Stick nicht eingesteckt), zeigt die App den Hinweis und versucht es
stündlich erneut. Ein Backup entsteht zuerst als `….partial` und bekommt seinen endgültigen Namen erst,
wenn alles kopiert ist. Ein halbes Backup (z. B. Stick zu früh abgezogen) wird entfernt und nie für vollständig gehalten.

## Backup und Wiederherstellung

Was ein Backup (automatisch, „Backup“-Knopf oder `privchain backup`) enthält:

| Datei/Ordner | Im Backup? | Bedeutung |
|---|---|---|
| `chain.db` | ✅ | die Blockchain |
| `node.wallet`, `user.wallet` | ✅ (verschlüsselt) | deine Schlüssel. Ohne Passwort nutzlos, mit Passwort vollwertig. |
| `node.json` | ✅ | Genesis-Hash, Einstellungen, Peers (Onion-Adressen im Klartext) |
| `ots/` | ✅ | Bitcoin-Nachweise |
| `notary/` | ✅ | Salts deiner Notarisierungen |
| `certs/` | ✅ | Titel, Datum und Transaktion deiner Zertifikate (zum Widerrufen nötig). **Backups von vor 1.12** enthalten hier vollständige Zertifikate mit Namen, Details und Salt. Lösch alte Backups, die du nicht mehr brauchst. |
| `tor/hs` | ✅ (ab 1.13) | Schlüssel deiner `.onion`-Adresse, **unverschlüsselt**. Wer das Backup hat, kann unter dieser Adresse auftreten. Backups von vor 1.13 enthalten ihn nicht: Auf einem neuen PC bekäme der Ersteller damit eine neue `.onion`-Adresse. |

`privchain backup` ohne Ziel schreibt nach `<datenordner>/backups/`. Ein Backup im Datenordner hilft nicht, wenn der PC
ausfällt: Kopier es auf einen USB-Stick oder ein anderes Laufwerk.

**Wiederherstellen in der App:** **Einstellungen → Aus Backup wiederherstellen**.
1. Den vollständigen Pfad des Backup-Ordners eintragen, z. B. `E:\PrivChain-Backups\privchain-backup-20261201-120000`,
   und **Backup prüfen** wählen. Die App prüft Datenbank und Blockchain und zeigt Blöcke, Genesis-Hash, Inhalt, ob es
   ein Ersteller-Backup ist und ob es zu deiner jetzigen Blockchain gehört. Geändert wird dabei nichts.
2. **Wiederherstellen …** und bestätigen. Gehört das Backup zu einer **anderen Blockchain**, fragt die App ein zweites Mal.
3. Die bisherigen Dateien werden nicht gelöscht, sondern umbenannt: `<name>.before-restore-<JJJJMMTT-HHMMSS>`
   (z. B. `chain.db.before-restore-20261206-101500`). Das geht auch mehrmals hintereinander. Geht beim Ersetzen etwas
   schief, kommt der alte Stand zurück.
4. Danach ist das **Netzwerk aus**. Schalte es unter **Netzwerk** wieder ein, wenn du so weit bist. Es gelten die
   Passwörter, die zum Zeitpunkt des Backups galten.

**Onion-Adresse:** Die App übernimmt `tor/hs` nur aus einem Backup des Erstellers (mit `node.wallet`), dort ist es
vorausgewählt und abwählbar. Aus einem Teilnehmer-Backup nie. Läuft der alte PC noch, schalte dort das Netzwerk aus:
Zwei Nodes mit derselben Onion-Adresse stören sich.

**Kommandozeile:** `privchain --data-dir "$env:LOCALAPPDATA\PrivChain\data" restore <backup-ordner>` bei geschlossener
App. Der Ablauf ist derselbe: prüfen, anzeigen, Rückfrage (`--yes` überspringt sie), zweite Rückfrage bei einer anderen
Blockchain (mit `--yes` oder ohne Terminal nur mit `--other-chain`). `--no-onion` übernimmt die Onion-Adresse nicht, `--onion` verlangt
sie (geht nur mit einem Ersteller-Backup).

## Netzwerk

Standardmäßig aus. Einschalten unter **Netzwerk → Netzwerk aktivieren (über Tor)**. Beim ersten Start verbindet sich
die App 1–3 Minuten mit dem Tor-Netzwerk und zeigt dann **deine Adresse** (`….onion`).

- **Du bist Ersteller** (du hast die Blockchain angelegt): Gib deine `.onion`-Adresse an Leute, die beitreten sollen. Nur
  dein Node erzeugt Blöcke. Transaktionen der Teilnehmer kommen bei dir an und landen im nächsten Block, den du erzeugst.
- **Beitreten:** Bei der Einrichtung „einer bestehenden Blockchain beitreten“ → `.onion`-Adresse und Wallet-Passwort.
  Danach erscheint der **Genesis-Hash**: Vergleiche ihn mit dem Ersteller, z. B. am Telefon. Stimmt er, wähl
  „Genesis-Hash stimmt, bestätigen“. Bis dahin sind Transaktionen, Blöcke und alle anderen Schreibaktionen gesperrt, auch
  nach einem Neustart der App. Stimmt er nicht → „Stimmt nicht, abbrechen“. Das löscht nichts: Die übernommene
  Blockchain, das Wallet und `node.json` werden in `….rejected-<Datum>` umbenannt, das Netzwerk wird ausgeschaltet.
  Schlägt der Beitritt fehl, ist das Netzwerk danach wieder aus, wenn es vorher aus war.
- **Als Teilnehmer** hast du nur **ein** Passwort (das Wallet-Passwort, kein Node-Passwort) und bekommst beim Beitreten
  **eigene 24 Wiederherstellungswörter**. Aufschreiben! Du erzeugst keine Blöcke: Deine Transaktionen werden an den
  Ersteller geschickt und erst bestätigt, wenn **sein** PC mit PrivChain und eingeschaltetem Netzwerk läuft und er einen
  Block erzeugt.
- Die App holt jede Minute neue Blöcke von allen eingetragenen Peers, „Jetzt abgleichen“ sofort.
- **Eigene Transaktionen** gehen einzeln an jeden Peer, jeweils nach einer zufälligen Pause von 5 bis 60 Sekunden und
  über eine eigene Tor-Verbindung. Bis eine Transaktion beim Ersteller ist, kann es also etwas dauern.
- **Onion-Adresse nur für den Ersteller:** Teilnehmer veröffentlichen keine eigene Adresse. Wer möchte, dass sich andere
  Teilnehmer direkt mit ihm verbinden, schaltet unter Netzwerk **„Für andere Teilnehmer erreichbar“** ein. Ausschalten
  behält die Adresse, beim nächsten Einschalten ist es wieder dieselbe.
- **Peer-Liste:** Die Onion-Adressen deiner Peers stehen unverschlüsselt in `node.json` und damit in jedem Backup.
- **„Abweichende Kette“** bei einem Peer heißt: Er hat bei derselben Höhe einen anderen Block als du. Meist wurde beim
  Ersteller ein Backup zurückgespielt. Die App wechselt nicht selbst, klär mit dem Ersteller, welche Kette gilt.
- Keine Portfreigabe, kein Server, keine Kosten. Niemand erfährt die IP-Adresse des anderen.
- Schutz gegen Missbrauch: Blöcke höchstens 4 MiB, höchstens 32 gleichzeitige Verbindungen und 60 fremde
  Transaktionen pro Minute (10 je Tor-Verbindung). Ausstehende Transaktionen, die älter als 24 Stunden sind, verfallen
  und müssen neu gesendet werden.

### Update auf 1.12 (Reihenfolge)
1.12 schreibt Transaktionen im Format v2: an die Blockchain gebunden, Zertifikate an den Aussteller-Schlüssel,
Notarisierungen mit Salt, Überweisungen ohne Wechselgeld-Kennzeichnung. Teilnehmer mit 1.8 bis 1.11 gleichen nur so
lange ab, bis der erste Block eine Transaktion v2 enthält. Danach sehen sie „Teilnehmer muss aktualisieren“.
1. **Zuerst den Ersteller aktualisieren.** Ein Ersteller mit 1.11 nimmt keine v2-Transaktionen an. Die Transaktionen
   aktualisierter Teilnehmer blieben dann ausstehend.
2. Dann alle Teilnehmer bitten, auf 1.12 zu aktualisieren. Auf der Seite Netzwerk steht bei veralteten Peers
   „Teilnehmer muss aktualisieren“.
3. Transaktionen im alten Format v1 bleiben gültig, bestehende Blockchains, PDFs und Zertifikatsdateien auch.

**Ausprobieren mit zwei Nodes auf einem PC** (PowerShell): Starte eine zweite App mit eigenem Datenordner:
```powershell
$env:PRIVCHAIN_HOME = "$env:LOCALAPPDATA\PrivChain-Test"; & "$env:LOCALAPPDATA\Programs\PrivChain\PrivChain.exe"
```
Im zweiten Fenster „beitreten“ und die `.onion`-Adresse der ersten App eintragen. Ohne Tor geht es auch mit der
**Test-Adresse** (`127.0.0.1:…`), die unter Netzwerk angezeigt wird.

## Zertifikate

In der App unter **Zertifikate**:
- **Ausstellen:** Aussteller, Titel, Empfänger, optional Details → es entstehen `Zertifikat <Titel> <Transaktion>.json`
  und `.pdf` in `Dokumente\PrivChain Nachweise` (`<Transaktion>` = die ersten 8 Zeichen der Transaktions-ID). Beide gibst
  du dem Empfänger. Danach **Block erzeugen**.
- **Was die App behält:** nur Titel, Datum und Transaktion (`certs/`). Namen, Details und Salt stehen ausschließlich in
  den Dateien für den Empfänger. Die App kann das PDF später nicht neu erzeugen.
- **Lokale Kopie löschen:** in der Liste „Von dir ausgestellt“. Löscht die Dateien dieser Transaktion im Ordner
  „PrivChain Nachweise“ und kürzt Einträge von vor 1.12 („alte Kopie mit Namen“) auf Titel, Datum und Transaktion. Der
  Eintrag bleibt in der Liste, Widerrufen geht weiter. Weitergegebene oder verschobene Kopien und alte Backups löscht die
  App nicht. Das ganze Löschkonzept: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#löschkonzept).
- **Prüfen:** die `.json`-Datei hineinziehen → ✓ gültig / ✗ widerrufen / ✗ nicht registriert (verändert oder gefälscht).
  Kommandozeile: `privchain cert verify <datei>.json` (Exit 0 gültig, 3 unbekannt, 4 widerrufen).
- **Widerrufen:** in der Liste „Von dir ausgestellt“. Nur der ursprüngliche Aussteller kann widerrufen, das erzwingt die Blockchain.

Datenschutz und Grenzen:
- In der Blockchain steht nur `SHA-256(Aussteller-Schlüssel + Inhalt + 128-Bit-Salt)`, signiert mit deinem
  Aussteller-Schlüssel. Keine Namen, keine Details, und durch den Salt lässt sich auch kein Name durchprobieren. Weil
  der Aussteller-Schlüssel mitzählt, kann niemand einen kopierten Fingerabdruck vor dir registrieren.
- Zertifikatsdateien ab 1.12 (`"version": 2`) prüft nur PrivChain 1.12 oder neuer.
- Der Aussteller-Schlüssel ist für alle Zertifikate derselbe, so lassen sie sich dir zuordnen. Der Ausstellername ist
  eine Selbstangabe, verlässlich ist die **Aussteller-Adresse**, wenn man sie aus vertrauenswürdiger Quelle kennt.
- Prüfen kann nur, wer Zugriff auf diese Blockchain hat. Ohne Netzwerk bist das nur du (bzw. wer eine Kopie deiner Blockchain bekommt).

## Externe Apps (z. B. CIVITAS)

Andere Programme auf demselben PC können Zertifikate ausstellen und Dateien notarisieren. In den Einstellungen einen
**API-Schlüssel** erzeugen (wird nur einmal angezeigt, neu erzeugen ersetzt ihn, löschen stoppt die Schnittstelle).
Dann läuft ein Server nur auf `http://127.0.0.1:8766` (Port in `node.json` als `ext_port`). Jede Anfrage braucht
`Authorization: Bearer pck_…`, Bodies sind JSON. Schreiben geht nur bei aktivem Entwicklermodus mit gemerktem
Wallet-Passwort, sonst `423 {"error": "locked"}`. Im Entwicklermodus schreiben externe Apps also ohne Passwortabfrage,
ohne Zeitgrenze, bis du „Sperren“ wählst oder die App beendest. Mit `"bitcoin": true` schickt `POST /ext/v1/notarize`
einen verschleierten Wert an die drei OpenTimestamps-Kalender, die dabei deine IP-Adresse sehen.
Risiken: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#api-schlüssel-für-externe-apps-und-automatische-blöcke).

| Anfrage | Body | Antwort |
|---|---|---|
| `GET /ext/v1/status` | – | `{version, height, genesis, wallet_ready, node_ready, auto_blocks}` |
| `POST /ext/v1/cert/issue` | `{title, holder, details?, issuer_name?}` | `{tx, doc}` (keine Dateien in „Nachweise“). Ab 1.12 hat `doc` zusätzlich `"version": 2` und `issuer_public_key`. |
| `POST /ext/v1/cert/revoke` | `{tx}` | `{id}` |
| `POST /ext/v1/cert/verify` | `{doc}` | wie `privchain cert verify` (`status`: valid/revoked/unknown), Zertifikate v1 und v2 |
| `POST /ext/v1/notarize` | `{sha256, bitcoin?}` | `{id, salt, proof, bitcoin?: {state: pending/error, …}}` |
| `GET /ext/v1/notary/<sha256>[?salt=<hex32>]` | – | `{found, confirmed, height, time, tx, bitcoin}` |

1.12 hat die Schnittstelle nur erweitert, Pfade, Fehlercodes und bestehende Felder sind gleich. `salt` und `proof`
(Nachweis-JSON) muss eine externe App nur speichern, wenn Dritte die Notarisierung auf einem **anderen** Node prüfen
sollen. Auf diesem PC findet `/ext/v1/notary/<sha256>` die Notarisierung auch ohne Salt.

Neue Einträge zählen erst nach dem nächsten Block. Dafür gibt es **automatische Blöcke** (Einstellung `auto_blocks`):
jede Minute ein Block, wenn Transaktionen ausstehen, dieser PC der Ersteller ist und das Node-Passwort gemerkt ist.

## Token (Lernwährung, kein echter Geldwert)

| Aktion | App (Seite **Token**) | Kommandozeile |
|---|---|---|
| Token erstellen | „Neuen Token erstellen“: Kürzel, Name, Gesamtmenge | `privchain token create PUNKT "Vereinspunkte" 10000` |
| Empfangen | „Neue Empfangsadresse“ | `privchain token receive` |
| Senden | Kürzel, Empfänger `pc1…`, Menge | `privchain token send PUNKT pc1… 250` |
| Guthaben | „Guthaben anzeigen“ | `privchain token balance` |

Danach wie immer **Block erzeugen**. So funktioniert es:
- **Feste Menge:** Die Gesamtmenge wird beim Erstellen festgelegt und kann nie erhöht werden, auch nicht vom Ersteller.
- **Kontostände:** Jede Adresse hat ein Guthaben. Die Blockchain berechnet es aus allen Blöcken neu und lehnt jede Überweisung
  ohne Deckung ab, auch wenn ein Block korrekt signiert ist.
- **Rest:** Jede genutzte Absenderadresse wird ganz ausgegeben, der Rest geht an eine **neue eigene Adresse**. In der
  Blockchain sieht er aus wie eine normale Zahlung (keine Wechselgeld-Kennzeichnung, Ausgänge in Zufallsreihenfolge).
  Die alten Adressen sind danach leer und werden nie wieder benutzt. Für Zahlungen an dich erzeugst du jedes Mal eine
  neue Empfangsadresse.
- **Mehrere Adressen:** Reicht keine einzelne Adresse, zahlt die Wallet aus mehreren (größte zuerst, bis zu 8 in einer
  Überweisung). **Grenze:** Wer die Blockchain sieht, erkennt, dass alle Absenderadressen einer Überweisung dir gehören.
- **Grenzen:** nur ganze Einheiten. Kontostände sind öffentlich in der Blockchain, Beträge nicht verschlüsselt. Solange nur dein
  Node existiert, bestimmst du allein, was gilt.

## Wiederherstellungswörter

- **Neue Blockchains (ab 1.4):** Beim Einrichten erscheinen einmalig 24 Wörter (BIP-39). Aus ihnen werden der
  Node-Schlüssel und alle Transaktionsschlüssel abgeleitet (SLIP-0010, Ed25519, Pfade `7563'/0'/0'` bzw. `7563'/1'/i'`).
- **Bestehende Blockchains:** Unter **Einstellungen → Wörter einrichten**. Ab dann erzeugte Schlüssel sind wiederherstellbar.
  Ältere Zufallsschlüssel und der Node-Schlüssel der Blockchain lassen sich nicht nachträglich in Wörter umwandeln,
  für sie bleibt das **Backup** nötig.
- **Wörter anzeigen:** Beim Ersteller fragt die App **beide** Passwörter (Wallet und Node) ab, damit das
  Wallet-Passwort allein nicht an den Node-Schlüssel heranführt. Teilnehmer brauchen weiterhin nur das Wallet-Passwort.
- **Wiederherstellen:** **Einstellungen → Wallet aus Wörtern wiederherstellen**. Die App durchsucht die Blockchain nach
  Transaktionen deiner abgeleiteten Schlüssel, auch nach Token-Empfangs- und Wechselgeld-Adressen.
  Token-Guthaben und das Widerrufen eigener Zertifikate sind danach wieder vollständig da.
  Vorhandene Wallet-Dateien werden umbenannt, nie gelöscht.
- **Grenze:** Die Wörter stellen Schlüssel wieder her, nicht die Blockchain-Daten. Ohne Netzwerk braucht es dafür weiterhin ein Backup.
- Wer die Wörter kennt, kann deine Schlüssel nutzen. Nur auf Papier und offline aufbewahren.
- **Ersteller nach dem Update auf 1.8.1:** einmal **Einstellungen → Wörter anzeigen** mit beiden Passwörtern aufrufen,
  das stellt das Wallet um. Backups von vor 1.8.1 enthalten die Wörter noch, geschützt nur durch das Wallet-Passwort:
  danach ein neues Backup machen und alte löschen oder so sicher aufbewahren wie die Wörter.

## Troubleshooting

| Problem | Lösung |
|---|---|
| `privchain` wird nicht gefunden | venv aktivieren oder `python -m privchain` verwenden |
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `error: wrong password or corrupted data` | falsches Passwort. Ohne Passwort ist ein Wallet nicht wiederherstellbar. |
| `no chain in … run privchain init` | falsches `--data-dir` oder noch nicht initialisiert |
| Port 8765 belegt | `privchain explorer --port 8800` |
| `validate` oder „Vollständig prüfen“ meldet Fehler | Backup wiederherstellen, siehe [Backup und Wiederherstellung](#backup-und-wiederherstellung) |
| Wiederherstellen: `… ist gesperrt (noch geöffnet)` | Eine andere Anwendung oder ein zweiter PrivChain-Prozess hat die Datei offen. PrivChain bzw. das Programm schließen und erneut versuchen. Nichts wurde verändert. |
| `node.json ist gesperrt – läuft gerade ein anderer PrivChain-Befehl?` | Ein anderer `privchain`-Befehl oder die App schreibt gerade `node.json`. Kurz warten und erneut versuchen. |
| PDF: `Diese Zeichen kann das PDF noch nicht darstellen: …` | Die Schrift DejaVu Sans hat diese Zeichen nicht. Den Text ohne sie schreiben. |
| `block timestamp too far in the future` | Systemuhr prüfen |
| „Der Computer wurde durch Windows geschützt“ (SmartScreen) | **Weitere Informationen → Trotzdem ausführen**. Die App hat kein kostenpflichtiges Microsoft-Zertifikat. |
| Wallet-Passwort vergessen | **Einstellungen → Wallet aus Wörtern wiederherstellen** mit deinen 24 Wörtern und einem neuen Passwort. Ohne Wörter (Blockchains vor 1.4 ohne „Wörter einrichten“) ist das Wallet verloren. |
| Automatisches Backup: `Ordner nicht erreichbar: …` | USB-Stick/Laufwerk einstecken oder unter **Einstellungen** einen anderen Zielordner wählen. Die App versucht es stündlich erneut. |
| Netzwerk bleibt bei „verbinde mit dem Tor-Netzwerk …“ oder zeigt „✗ Fehler“ | Netzwerk aus- und wieder einschalten. Prüfen, ob Firewall/Virenscanner `tor.exe` im PrivChain-Ordner blockiert. In manchen Netzen (Firma, Schule) ist Tor gesperrt. |
| `peer runs a different blockchain (genesis does not match)` | Die Adresse gehört zu einer anderen Blockchain. `.onion`-Adresse beim Ersteller nachfragen. |
| `peer sent an invalid block – rejected (…)` | Der Peer liefert ungültige Daten. Nichts wurde übernommen. Peer entfernen und den Ersteller informieren. |
| `only the creator of this blockchain produces blocks …` | Du bist Teilnehmer. Deine Transaktionen gehen an den Ersteller und landen in seinem nächsten Block. |
| Nach dem Start fehlt der Genesis-Hash bzw. das Netzwerk meldet `genesis does not match`, im Datenordner liegt `node.json.corrupt-…` | `node.json` war beschädigt und wurde beiseitegelegt. App schließen, `node.json` aus dem letzten Backup in den Datenordner kopieren, App starten. |
| Transaktionen bleiben „ausstehend“ | Der Ersteller ist offline oder hat noch keinen Block erzeugt. Warten, bis er online ist. Nach 24 Stunden verfallen sie und müssen neu gesendet werden. |

## Roadmap

| Phase | Stand |
|---|---|
| 1 Fundament (Core, Genesis, Blöcke, Transaktionen, Validierung, Speicher, Tests) | ✅ fertig |
| 2 Explorer | ✅ fertig (nur lesend) |
| 3 Wallet | ✅ Schlüssel, Adressen, Signaturen, verschlüsselte Speicherung, Backup, Wiederherstellungswörter (1.4), Kontostände (1.5), Wiederherstellen eines Backups in der App (1.13) |
| 4 API | ✅ Lese-API. Schreib-API für die Desktop-App (Sitzungs-Token, ein Vorgang gleichzeitig). API-Schlüssel für externe Apps (1.10, nur Loopback) |
| Desktop-App + Updates | ✅ Windows-Installer, eigenes Fenster, signierte Opt-in-Updates über GitHub Releases |
| 5 Netzwerk | ✅ Tor-Onion-Services (1.8), Beitreten, Abgleich, Weiterleitung von Transaktionen. Offen: mehrere Authorities |
| 6 Privacy | ✅ Tor-Transport (1.8). Einzelversand mit Zufallspausen, Onion nur für Ersteller, Notarisierung mit Salt, Zertifikate ohne lokale Namen (1.12). Offen: Confidential Transactions, ZK-Proofs |
| 7 Token, Zertifikate, Smart Contracts, Plugins | ✅ Token (1.5), Zertifikate (1.7). ⏳ Smart Contracts, Plugins nicht implementiert |

## Lizenz

MIT, siehe [LICENSE](LICENSE). Mitgelieferte Drittanbieter-Dateien (jsQR, DejaVu-Schrift) behalten ihre eigenen
Lizenzen (siehe oben).
