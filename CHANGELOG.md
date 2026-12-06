# Änderungen

Alle Versionen von PrivChain, die neueste oben. Die Desktop-App holt Updates nur, wenn du es erlaubt hast
(siehe [README](README.md#automatische-updates)).

## 1.13.0 – Fehlerbehebungen, Wiederherstellung in der App, schnellerer Abgleich

Transaktions- und Blockformat bleiben unverändert, ebenso das P2P-Protokoll. 1.12 und 1.13 gleichen miteinander ab.

**Nach dem Update**
- **Neues Backup machen.** Backups von vor 1.13 enthalten den Onion-Schlüssel (`tor/hs`) nicht. Stellt der Ersteller
  so ein Backup auf einem neuen PC wieder her, bekommt er eine neue `.onion`-Adresse und muss sie allen Teilnehmern
  geben. Neue Backups enthalten ihn. Bewahr sie so sicher auf wie den Datenordner: Wer das Backup hat, kann unter
  deiner Onion-Adresse auftreten.
- **Wiederherstellen behält die alten Daten.** Der bisherige Stand wird in `<name>.before-restore-<Zeit>` umbenannt,
  nicht gelöscht. Wenn alles passt, kannst du diese Dateien und Ordner selbst löschen.
- **Nach dem Wiederherstellen ist das Netzwerk aus.** Schalte es unter **Netzwerk** wieder ein. Läuft der alte PC
  noch mit derselben Onion-Adresse, schalte dort vorher das Netzwerk aus.
- **Beitreten braucht eine Bestätigung.** Nach dem Beitreten bleiben alle Schreibaktionen gesperrt, bis du „Genesis-Hash
  stimmt, bestätigen“ wählst. Bereits beigetretene Nodes sind nicht betroffen.
- **Skripte prüfen, die Exit-Codes von `privchain` auswerten.** Interne Fehler enden jetzt mit 70 statt mit einem
  Python-Traceback (Exit 1). Fehlende Dateien, Netzwerk- und Datenbankfehler enden mit 1 und einer Meldung. `validate`
  und `verify` melden eine ungültige Blockchain weiter mit 2. Alle Codes: `privchain --help` oder README.
- **`privchain backup` ohne Ziel** schreibt jetzt nach `<datenordner>/backups/` statt in den aktuellen Ordner.
- **PDFs sind größer:** Ein Zertifikat hat jetzt etwa 41 KB statt etwa 2 KB, weil die Schrift eingebettet ist.

**Leistung**
- Abgleich: Jeder empfangene Block wird nur noch gegen den gespeicherten Zustand geprüft, statt die ganze Blockchain
  nachzuspielen. Gemessen mit 10.000 Transaktionen in 500 Blöcken: 500 Blöcke abgleichen 7,8 s → 1,5 s.
- Dashboard, Nachweise und Export prüfen nicht mehr bei jedem Aufruf alle Blöcke. Die App prüft beim Start einmal
  vollständig, danach nur neue Blöcke. Gleiche Messung: Prüfergebnis abrufen vorher etwa 1,35 s, jetzt unter 1 ms,
  mit einem neuen Block etwa 1 ms.
  Die Datenbank-Integritätsprüfung läuft für Anzeigen höchstens alle 10 Minuten und nur nach neuen Blöcken.
- Neu auf dem Dashboard: **Vollständig prüfen** prüft sofort jeden Block und die ganze Datenbank. Daneben steht, wann
  zuletzt vollständig geprüft wurde. `privchain validate` prüft weiter immer vollständig.
- Ein Block wird zuerst mit den günstigen Prüfungen geprüft (Merkle-Root, Block-Hash, Blocksignatur), erst danach die
  Signaturen aller Transaktionen.

**Netzwerk**
- Aus- und schnelles Wiedereinschalten startet keinen zweiten Abgleich mehr. Start und Stopp laufen nacheinander.
- `node.json` ist zwischen App und Kommandozeile mit einer Dateisperre geschützt. Kann das Laufwerk keine Sperre
  (manche Netzlaufwerke), arbeitet PrivChain mit einer Warnung ohne sie weiter.
- Schlägt ein Beitritt fehl, ist das Netzwerk danach wieder aus, wenn es vorher aus war.
- Der Vergleich des Genesis-Hashes beim Beitreten lässt sich nicht mehr durch Neuladen überspringen. Die App merkt sich
  den offenen Beitritt in `node.json`.
- „Abbrechen“ beim Beitreten geht nur noch, solange der Beitritt auf Bestätigung wartet. Vorher konnte ein Teilnehmer
  damit jederzeit seine Blockchain und sein Wallet wegbenennen.

**Backup/Wiederherstellung**
- Backups enthalten `tor/hs` (Onion-Schlüssel).
- Neu in der App: **Einstellungen → Aus Backup wiederherstellen**. Die App prüft das Backup zuerst und zeigt Blöcke,
  Genesis-Hash, Inhalt und ob es ein Ersteller-Backup ist. Ersetzt wird erst nach deiner Bestätigung.
- Wiederhergestellt werden Blockchain, Wallets, `node.json`, `ots/`, `certs/`, `notary/` und – nur aus einem Backup des
  Erstellers (mit `node.wallet`) – die Onion-Adresse. Vorher ersetzte `privchain restore` nur die Datenbank.
- Wiederherstellen geht mehrmals hintereinander. Vorher brach es ab, wenn `chain.db.before-restore` schon existierte.
- Schlägt das Ersetzen fehl, kommt der alte Stand zurück.
- Ein Backup einer anderen Blockchain lässt sich nur nach einer zweiten Bestätigung wiederherstellen.
- Was im Backup fehlt, bleibt nicht zurück: Ein Teilnehmer-Backup über einem Ersteller-Node benennt auch den alten
  `node.wallet` um, sonst hätte die App mit einem fremden Schlüssel als Ersteller weitergearbeitet.
- Ein Abgleich, der beim Ausschalten noch lief, schreibt nicht mehr in eine inzwischen ersetzte Blockchain.

**Eingaben**
- Token erstellen legt erst nach gültiger Eingabe neue Schlüssel im Wallet an.
- Eine Datentransaktion nur aus Leerzeichen lehnen App und Kommandozeile ab. Token-Name und -Kürzel werden ohne Leerzeichen am Rand
  signiert.
- Zertifikate: Die Eingabefelder der App haben dieselben Längengrenzen wie der Server (Aussteller 80, Titel 120,
  Empfänger 120, Details 1000 Zeichen). Vorher ließ die App bei Details bis zu 4096 Zeichen zu. Die Details haben
  einen Zeichenzähler.
- Adressen in Großbuchstaben (`PC1…`) werden angenommen und klein geschrieben.
- Die App notarisiert eine bereits notarisierte Datei nicht noch einmal, auch nicht bei Doppelklick oder aus einem
  zweiten Tab. Erneut notarisieren geht nur ausdrücklich. Die Schnittstelle für externe Apps (`/ext/v1/notarize`)
  legt aus Kompatibilitätsgründen weiter eine neue Notarisierung an.
- Die Zertifikatsliste zeigt die Transaktion und sortiert gleiche Tage stabil. Zwei Zertifikate mit gleichem Titel
  am selben Tag sind unterscheidbar.

**PDF**
- Texte in Nachweisen und Zertifikaten verwenden die mitgelieferte Schrift DejaVu Sans. Namen wie Łukasz, Ağaoğlu oder in
  kyrillischer Schrift erscheinen richtig statt mit „?“. Eingebettet werden nur die benutzten Zeichen.
- Fehlt der Schrift ein Zeichen, wird das Zertifikat (App und Kommandozeile) mit „Diese Zeichen kann das PDF noch nicht darstellen: …“
  abgelehnt, statt „?“ zu drucken.
- Lizenz der Schrift: `privchain/fonts/LICENSE-DejaVu.txt`.

**Kommandozeile**
- Saubere Fehlermeldungen statt Traceback bei fehlenden Dateien, Datenbank-, Netzwerk- und Eingabefehlern.
  Vollständige Meldung mit `PRIVCHAIN_DEBUG=1`.
- Exit-Codes festgelegt und in `privchain --help` beschrieben: 0 OK, 1 Fehler, 2 Aufruf falsch bzw. Blockchain
  ungültig, 3 nicht gefunden, 4 Zertifikat widerrufen, 70 interner Fehler, 130 abgebrochen.
- Neu: `privchain cert issue`, `privchain cert revoke`, `privchain wallet words show`.
- `privchain restore` stellt alles wieder her wie die App, mit Rückfrage. Optionen: `--yes`, `--onion`/`--no-onion`,
  `--other-chain`.
- `privchain notarize` verweigert eine bereits notarisierte Datei auch dann, wenn die App sie gleichzeitig notarisiert.
- Solange ein Beitritt auf Bestätigung wartet, lehnt auch die Kommandozeile Schreibbefehle ab (wie die App).

**Oberfläche**
- Ein langsamer Seitenaufbau überzeichnet nach einem Seitenwechsel nicht mehr die neue Seite.
- Alle Fehler erscheinen als Meldung, auch beim Beitreten, beim Update-Schalter und wenn der Server keine JSON-Antwort
  schickt.
- Neue Seite „Genesis-Hash vergleichen“ nach dem Beitreten, Wiederherstellen unter Einstellungen, „Vollständig prüfen“
  auf dem Dashboard.

**Tests**
- Neue Tests je Themenblock: `tests/test_perf_113.py`, `test_net_113.py`, `test_backup_113.py`, `test_input_113.py`,
  `test_pdf_113.py`, `test_cli_113.py`, `test_api_113.py`, `test_ui_113.py`.
- Messskript für den Abgleich: `tools/bench_sync.py`.
- Release-Build: Der Smoke-Test prüft, dass die Schrift im Paket liegt.

**Bekannte Grenzen**
- Ein Block unterhalb des letzten Blocks, der direkt in der Datenbank geändert wurde, fällt erst bei der nächsten
  vollständigen Prüfung auf: beim App-Start, mit „Vollständig prüfen“ oder `privchain validate`.
- Unter Windows lässt sich eine Datei, die ein anderes Programm offen hat, nicht umbenennen. Das Wiederherstellen
  bricht dann mit „… ist gesperrt (noch geöffnet)“ ab und lässt die Daten unverändert.
- Getestet wurde mit lokalen Test-Peers ohne Tor. Abgleich, Beitritt und Wiederherstellen der Onion-Adresse über das
  echte Tor-Netz sind für 1.13 nicht getestet.
- Die App kann nicht prüfen, ob du den Genesis-Hash wirklich mit dem Ersteller verglichen hast.

## 1.12.0 – Datenschutz und Protokoll-Sicherheit

**Nach dem Update**
- **Ersteller zuerst.** Aktualisiere den PC des Erstellers vor den Teilnehmern. Sobald ein Block eine Transaktion im neuen
  Format v2 enthält, gleichen Teilnehmer mit 1.8 bis 1.11 nicht mehr ab und sehen „Teilnehmer muss aktualisieren“.
  Sag allen Teilnehmern, dass sie auf 1.12 aktualisieren sollen.
- **Alte Zertifikatskopien löschen.** Unter **Zertifikate** sind Zertifikate von vor 1.12 als „alte Kopie mit Namen“
  markiert. Wenn der Empfänger seine Dateien hat, wähl „Lokale Kopie löschen“.
- **Alte Backups enthalten Namen.** Backups von vor 1.12 enthalten die vollständigen Zertifikatskopien (Namen, Details,
  Salt) weiter. Automatische Backups verschwinden nach 10 Läufen. Manuelle Backups, die du nicht mehr brauchst, löschst du
  selbst.
- **Nachweise mit Salt weitergeben.** Neue Notarisierungen kann ein Dritter nur mit Datei **und** Salt prüfen. Gib den
  Nachweis (PDF oder `… - Nachweis.json`) mit.
- **CIVITAS und andere externe Apps** laufen unverändert weiter. `/ext/v1` hat nur zusätzliche Felder bekommen.

**Transaktionsformat v2**
- Jede neue Transaktion nennt die Blockchain, für die sie signiert ist (Genesis-Hash). Auf einer anderen
  PrivChain-Blockchain ist sie ungültig und lässt sich dort nicht wiederholen.
- Zertifikate: Der Fingerabdruck enthält jetzt den Schlüssel des Ausstellers. Wer einen fremden Fingerabdruck kopiert
  und schneller in einen Block bringt, blockiert damit nicht mehr das echte Zertifikat.
- Notarisierung mit Salt: In der Blockchain steht nur `SHA-256(Domäne ‖ Salt ‖ Datei-Hash)` mit 128 Bit Zufall. Wer
  ein bekanntes Formular hat, kann nicht mehr nachsehen, ob du es notarisiert hast. Auf diesem PC findet die App die
  Notarisierung weiter allein über die Datei (Salts liegen in `notary/` und im Backup). Auf anderen Nodes braucht die
  Prüfung den Salt: App-Feld „Salt aus dem Nachweis“ oder „Nachweis.json laden“, Kommandozeile `privchain verify --salt`.
- Token-Überweisungen haben mehrere Absender- und Empfänger-Adressen in zufälliger Reihenfolge. Jeder Eingang nennt
  seinen Betrag, die Wallet gibt jede Absender-Adresse ganz aus, der Rest ist eine normale Ausgabe ohne Kennzeichnung als Wechselgeld. Mehrere Absender-Adressen
  in einer Überweisung bleiben als zusammengehörig erkennbar, wie vorher die gleichzeitigen Einzelüberweisungen.
- Transaktionen im alten Format v1 bleiben gültig. Bestehende Blockchains, PDFs und Zertifikatsdateien lassen sich
  weiter prüfen.

**Netzwerk**
- Eigene Transaktionen gehen einzeln an jeden Peer, nach einer zufälligen Pause von 5 bis 60 Sekunden und jeweils über
  eine eigene Tor-Verbindung. Ein abgelehnter Versand wird nicht wiederholt.
- Nur der Ersteller veröffentlicht eine Onion-Adresse. Teilnehmer können sie unter **Netzwerk** einschalten („Für andere
  Teilnehmer erreichbar“), das braucht man nur, wenn sich andere Teilnehmer direkt verbinden sollen.
- Bitcoin-Verankerung läuft bei eingeschaltetem Netzwerk über Tor. Ist Tor noch nicht bereit, gibt es eine Fehlermeldung
  statt einer direkten Verbindung. „Alle aktualisieren“ läuft im Hintergrund, ein Nachweis nach dem anderen mit 10 bis
  60 Sekunden Pause. `privchain anchor` und `privchain anchor-update` verweigern bei eingeschaltetem Netzwerk.
- Peers verraten keine App-Version und keine Uhrzeit mehr (`/p2p/info` ohne Version, Antworten ohne `Date`/`Server`).
  Neu ist eine Protokollnummer (2).
- Höchstens 10 fremde Transaktionen pro Minute je Tor-Verbindung, zusätzlich zur Obergrenze von 60 insgesamt.
- Haben Peer und eigener Node bei derselben Höhe verschiedene Blöcke, zeigt die Seite **Netzwerk** „Abweichende Kette“
  statt eines allgemeinen Fehlers. Die App wechselt die Kette nicht selbst.

**Zertifikate**
- Die App speichert von neuen Zertifikaten nur Titel, Datum, Transaktion und Fingerabdruck (`data/certs/`), keine
  Namen, keine Details, keinen Salt. Das vollständige Zertifikat steht nur in den Dateien für den Empfänger. Ihre Namen
  enthalten keinen Empfängernamen mehr: `Zertifikat <Titel> <Transaktion>.json` und `.pdf`.
- Neu: „Lokale Kopie löschen“. Löscht die Zertifikatsdateien dieser Transaktion im Ordner „PrivChain Nachweise“ und kürzt
  alte Kopien. Der Eintrag in der Liste bleibt, Widerrufen geht weiter.

**Oberfläche und Kommandozeile**
- Die Fußzeile zeigt den echten Netzwerkstatus, z. B. „Netzwerk aus · Daten nur auf diesem PC“ oder „Netzwerk an (Tor) ·
  Blockchain wird mit 2 Peers geteilt“. `privchain status` zeigt Netzwerk, Anzahl der Peers und ob eine Onion-Adresse
  veröffentlicht wird.
- Beim Erstellen eines Tokens steht der Hinweis, dass Name und Kürzel für immer lesbar in der Blockchain stehen.

**Sicherheit**
- Verschlüsselte Inhalte aus der Blockchain werden nur mit den Standard-Parametern (Argon2id t=3, 64 MiB, p=4)
  entschlüsselt. Präparierte Parameter können keinen Speicher mehr belegen.
- Release-Build: Tor Expert Bundle und Inno Setup mit fester Version und SHA-256, CI-Abhängigkeiten mit Hashes. Details in
  [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md).

## 1.11.0 – Neues Design und überarbeitete Texte

**Design**
- Die Oberfläche ist neu gestaltet: ruhige graue Flächen, Petrol als einzige Akzentfarbe, einheitliche Abstände und
  Schriftstärken, Hashes und Zahlen in Festbreitenschrift. Farbig ist nur noch die Blockkette auf der Übersicht.
- Funktionen, Seiten und Bedienung bleiben gleich.

**Texte**
- Alle Texte in App und Doku überarbeitet: kürzer, direkter, einheitliche Begriffe (Blockchain, Transaktion,
  API-Schlüssel, Wiederherstellungswörter, ausstehend, Backup).
- Fehlermeldungen aus dem Programm erscheinen jetzt auf Deutsch, auch in der Konsole. Die Fehlercodes der externen
  Schnittstelle (`locked`, `unauthorized`) bleiben gleich.

**Sicherheitshinweise präzisiert**
- Externe Apps mit API-Schlüssel können eine Bitcoin-Verankerung auslösen. Dann sehen die OpenTimestamps-Server deine
  IP-Adresse. Das steht jetzt in App und Doku.
- Die Update-Suche erklärt, dass GitHub deine IP-Adresse und die Kennung von PrivChain sieht und dass die Suche per
  Knopfdruck auch ohne automatische Prüfung möglich ist.
- Der Entwicklermodus-Dialog nennt zusätzlich: externe Apps können dann ohne Passwort schreiben, Schadsoftware auf dem PC
  könnte die Passwörter aus dem Arbeitsspeicher lesen, und es gibt kein Zeitlimit.
- „Netzwerk aus“ bedeutet: keine Verbindung zu anderen Nodes. Update-Suche und Bitcoin-Verankerung verbinden sich davon
  unabhängig direkt.

## 1.10.0 – Externe Apps und automatische Blöcke

**Externe Apps (z. B. CIVITAS)**
- Neu in den Einstellungen: „Externe Apps“. Ein API-Schlüssel erlaubt anderen Programmen auf diesem PC, Zertifikate
  auszustellen, zu widerrufen und zu prüfen sowie Dateien zu notarisieren (optional mit Bitcoin-Zeitstempel).
- Die Schnittstelle läuft nur auf `127.0.0.1` (Port 8766) und nur, solange ein Schlüssel existiert. Der Schlüssel wird
  genau einmal angezeigt, gespeichert wird nur sein Hash. „Neu erzeugen“ macht den alten ungültig, „Löschen“ beendet die
  Schnittstelle.
- Schreiben geht nur im Entwicklermodus mit gemerktem Wallet-Passwort. Passwörter nimmt die Schnittstelle nie an.
  Details und API in der [README](README.md#externe-apps-z-b-civitas).

**Automatische Blöcke**
- Schalter „Blöcke automatisch erzeugen (alle 60 s)“ für den Ersteller der Kette: Warten Transaktionen, entsteht jede
  Minute ein Block. Nur mit gemerktem Node-Passwort. Letzter Lauf, letzter Block und letzter Fehler stehen darunter.

**Sicherheit**
- Wer den Schlüssel hat, kann bei aktivem Entwicklermodus ohne Rückfrage ausstellen, widerrufen und notarisieren.
  Siehe [Bedrohungsmodell](docs/THREAT_MODEL.md).

## 1.9.0 – Wallet und Entwicklermodus

**Wallet**
- Der Bereich „Token“ heißt in der App jetzt „Wallet“: großer Kontostand, Knöpfe „Senden“ und „Empfangen“,
  Token als Karten.
- Verlauf mit Ein- und Ausgängen (auch noch wartende). Zahlungen an dich selbst und Wechselgeld erscheinen nicht doppelt.
- „Empfangen“ zeigt deine Adresse groß, zum Kopieren und als QR-Code.
- „Senden“ kann einen QR-Code einlesen: mit der Webcam oder aus einem Bild bzw. Screenshot (Strg+V). Die Adresse wird
  nur eingetragen, gesendet wird erst nach deinem Klick. Beim Senden wählst du den Token aus einer Liste.

**Entwicklermodus**
- Häkchen „Entwicklermodus: Passwörter für diese Sitzung merken“ in den Einstellungen und bei Passwortabfragen.
- Wallet- und Node-Passwort werden nur im Arbeitsspeicher der laufenden App gemerkt, nie auf der Festplatte und nie im
  Browser. Jedes Passwort wird vor dem Merken geprüft.
- Solange er aktiv ist, steht „Entwicklermodus aktiv“ mit dem Knopf „Sperren“ sichtbar in der App. Sperren, ein Neustart
  der App oder eine Wiederherstellung aus den Wörtern löscht die gemerkten Passwörter.
- Achtung: Solange er aktiv ist, kann jeder an diesem PC ohne Passwort senden, Blöcke erzeugen, die Wörter sehen oder das
  Passwort ändern. Siehe [Bedrohungsmodell](docs/THREAT_MODEL.md).

**Einstellungen**
- Neu: „Passwort ändern“ für Wallet und (beim Ersteller) Node – bisher nur über die Kommandozeile.

**Drittanbieter**
- jsQR 1.4.0 (Apache-2.0) liegt zum Lesen von QR-Codes lokal in der App, mit fest geprüfter Prüfsumme. Es wird nichts
  aus dem Internet geladen.

## 1.8.2 – Neues Design

Nur die Oberfläche ist neu. Funktionen, Daten und Schnittstellen bleiben unverändert.

**Logo und Farben**
- Neues Logo: ein „P“ aus Blöcken, als App-Icon und im Browser-Tab. Gut lesbar auch in 16 Pixeln.
- Eigene Farbpalette für hell und dunkel, Systemschrift statt Code-Schrift für normale Links.

**Aufbau**
- Seitenleiste mit den Gruppen „Ansehen“ und „Aktionen“ auf breiten Fenstern, Knopf „Menü“ auf schmalen.
- Übersicht mit Statusleiste oben und klarer Reihenfolge.
- Alle Seiten haben eine Überschrift mit kurzer Erklärung. Tabellen werden auf schmalen Fenstern zu Karten.
- Datumsangaben im deutschen Format.

**Block-Ansicht**
- Die letzten Blöcke als Karten nebeneinander, links ein Feld „wartend“ mit der Zahl der noch nicht aufgenommenen
  Transaktionen. Farben zeigen die Art der Transaktionen (Daten, Notar, Token, Zertifikat, Sonstige).
- Ein Klick öffnet den Block. Neue Blöcke gleiten sanft herein, außer wenn „Bewegung reduzieren“ eingestellt ist.

**Block- und Transaktionsdetails**
- Oben das Wichtige, darunter zugeklappt „Technische Details“. Bezeichnungen auf Deutsch.

**Barrierefreiheit**
- Geprüft nach WCAG 2.1 AA in hell und dunkel: Kontraste, Bedienung nur mit Tastatur, sichtbarer Fokus,
  Beschriftungen für Bildschirmleser. Fehler werden angesagt.

## 1.8.1 – Fehlerbehebungen und Sicherheit

**Wiederherstellung**
- „Wallet aus Wörtern wiederherstellen“ findet jetzt auch Token-Empfangs- und Wechselgeld-Adressen. Vorher konnten nach
  einer Wiederherstellung Token-Guthaben fehlen. Das Guthaben ist danach genau so hoch wie vorher.
- Der Aussteller-Schlüssel für Zertifikate wird wiederhergestellt. Alte Zertifikate lassen sich danach wieder widerrufen.

**Schutz des Block-Schlüssels (Ersteller)**
- „Wörter anzeigen“ verlangt beim Ersteller einer Blockchain jetzt **Wallet- und Node-Passwort**. Bisher reichte das
  Wallet-Passwort, um über die Wörter auch an den Schlüssel zu kommen, der Blöcke signiert.
- Die Wörter liegen beim Ersteller nicht mehr im Nutzer-Wallet, sondern verschlüsselt im Node-Wallet.
- Teilnehmer (beigetretene Nodes) brauchen weiterhin nur das Wallet-Passwort.

**Updates**
- Der private Update-Schlüssel wird nur noch in einem eigenen Signier-Job verwendet, der den fertigen Installer signiert.
  Der öffentliche Schlüssel ist fest im Quellcode eingetragen. GitHub Actions und Build-Abhängigkeiten sind auf
  exakte Versionen gepinnt.

**Einstellungen und Backup**
- `node.json` wird unter Sperre und atomar geschrieben. Gleichzeitige Änderungen gehen nicht mehr verloren, eine
  beschädigte Datei bringt die App nicht mehr dauerhaft zum Absturz (Kopie als `node.json.corrupt-<Zeit>`). Der darin
  gepinnte Genesis-Hash fehlt dann, siehe Troubleshooting im README.
- Ein Backup entsteht zuerst als `….partial` und bekommt seinen Namen erst, wenn alles kopiert ist. Halbe Backups
  werden entfernt. Zwei Backups in derselben Sekunde schlagen nicht mehr fehl (Endung `-2`, `-3`). Fehler beim automatischen Backup werden
  in den Einstellungen angezeigt, statt die Sicherung still abzubrechen.

**Netzwerk**
- Jeder Fehler beim Start von Tor führt zum Status „✗ Fehler“ mit Meldung, statt endlos „verbinde …“ anzuzeigen.
- Abgleich: Blöcke müssen lückenlos aufeinander folgen. Ein Peer mit unpassenden oder kaputten Daten beendet nur den
  Abgleich mit diesem Peer, der Abgleich mit den anderen läuft weiter. Keine Endlosschleife mehr.
- Grenzen gegen Missbrauch: Block höchstens 4 MiB, Antworten höchstens 8 MiB, höchstens 32 gleichzeitige Verbindungen,
  höchstens 60 eingehende Transaktionen pro Minute, Prüfung des Host-Headers, 30 s Timeout.
- Wartende Transaktionen, die älter als 24 Stunden sind, verfallen.

**Dokumentation**
- README und `docs/` auf den Stand von 1.8 gebracht: Verbindungen nur mit Zustimmung, Abhängigkeiten, Backup-Inhalt,
  Wiederherstellen mit der App, Teilnehmer-Rolle, Fehlermeldungen. Neu: diese Datei.

### Was du nach dem Update tun solltest
- **Ersteller einer Blockchain:** Einmal **Einstellungen → Wörter anzeigen** aufrufen und beide Passwörter eingeben.
  Dabei stellt die App dein Wallet auf das neue Format um (eine Wiederherstellung aus Wörtern tut das ebenfalls). Bis
  dahin liegen die Wörter noch im alten Format im Nutzer-Wallet.
- **Ersteller: alte Backups.** Backups von vor 1.8.1 (und Dateien `user.wallet.before-recovery-*`) enthalten die Wörter
  weiterhin im alten Format, also nur mit dem Wallet-Passwort geschützt. Nach der Umstellung ein neues Backup machen und
  die alten löschen, oder sie so sicher aufbewahren wie die Wörter selbst. Ganz behebt das nur eine neue Blockchain mit neuen Wörtern.
- **Wer schon einmal aus Wörtern wiederhergestellt hat** und Token oder Zertifikate nutzt: die Wiederherstellung mit
  1.8.1 wiederholen, damit fehlende Adressen und der Aussteller-Schlüssel gefunden werden. Vorhandene Wallet-Dateien
  werden dabei umbenannt, nicht gelöscht.
- Transaktionen, die länger als 24 Stunden unbestätigt waren, sind verfallen: bei Bedarf neu senden.
- **Zwei Nodes auf einem PC (Test-Adresse `127.0.0.1:…`):** beide auf 1.8.1 aktualisieren. Ein 1.8.0-Node wird vom
  1.8.1-Server abgewiesen (Host-Prüfung). Verbindungen über `.onion`-Adressen sind nicht betroffen.
- Blöcke sind jetzt höchstens 4 MB groß. Eine Kette aus 1.8.0, die schon einen größeren Block enthält, gilt danach als
  ungültig. Bei normaler Nutzung entstehen solche Blöcke nicht (dafür bräuchte es Hunderte große Transaktionen in einem Block).

## 1.8.0 – Netzwerk über Tor
- Peer-to-Peer-Netzwerk: anderen Blockchains beitreten, Blöcke abgleichen, Transaktionen weiterleiten.
- Verbindungen nur über Tor-Onion-Services. Keine Portfreigabe, niemand sieht die IP-Adresse des anderen.
- Nur der Ersteller erzeugt Blöcke. Jeder empfangene Block wird vollständig geprüft.
- Beitreten mit Vergleich des Genesis-Hashes und „Abbrechen“ (benennt die Dateien um, löscht nichts).
- Der Windows-Installer enthält Tor, nur wenn dessen PGP-Signatur geprüft ist.
- Nachtrag: Tor-Ausgabe wird beim Beenden sauber geschlossen.

## 1.7.0 – Zertifikate
- Signierte, prüfbare und widerrufbare Bescheinigungen. In der Kette steht nur ein Fingerabdruck mit Zufallswert.
- Widerruf nur durch den ursprünglichen Aussteller, nur einmal. Prüfen per Datei oder `privchain cert verify`.
- Ausgestellte Zertifikate liegen lokal und sind im Backup enthalten.

## 1.6.0 – Automatisches Backup
- Tägliches Backup in einen Ordner deiner Wahl (z. B. USB-Stick), die neuesten 10 bleiben.
- Nicht erreichbarer Ordner wird angezeigt und stündlich erneut versucht. Knopf „Jetzt sichern“.

## 1.5.0 – Eigene Token (Lernwährung)
- Token mit fester Gesamtmenge erstellen, empfangen, senden, Kontostände anzeigen.
- Die Kette verhindert Überziehen und Doppelausgaben, auch in korrekt signierten Blöcken.
- Wechselgeld auf eine neue eigene Adresse, Zahlung aus mehreren Adressen.

## 1.4.0 – PDF-Nachweis, eigene Bitcoin-Prüfung, Wiederherstellungs-Wörter
- Nachweis als PDF mit Fingerabdruck, Notarisierung, Bitcoin-Block und Prüfanleitung.
- „Mit Bitcoin prüfen“: Blockheader von zwei unabhängigen Explorern, Proof-of-Work und Merkle-Wurzel werden lokal geprüft.
- 24 Wiederherstellungs-Wörter (BIP-39). Neue Ketten leiten auch den Node-Schlüssel daraus ab, bestehende Wallets
  können Wörter nachträglich einrichten.

## 1.3.0 – Bitcoin-Verankerung
- Optionale Verankerung notarisierter Dateien in Bitcoin über OpenTimestamps.
- Die Kalender sehen nie den Fingerabdruck der Datei. `.ots`-Nachweise zum unabhängigen Prüfen.

## 1.2.0 – Datei-Notarisierung
- Fingerabdruck (SHA-256) einer Datei speichern und später prüfen, ob sie unverändert ist. Kein Dateiname in der Kette.
- `privchain notarize` und `privchain verify`. Datenbank-Schema v2, die App migriert beim Start.

## 1.1.1 – Kleinigkeiten
- Eigenes App-Symbol, Versionsanzeige in den Einstellungen, Fenstertitel „PrivChain“.

## 1.1.0 – Desktop-App
- Desktop-App für Windows mit Installer, Schreibaktionen nur mit Sitzungstoken.
- Signierte Updates über GitHub Releases, nur nach Zustimmung.
- Releases entstehen automatisch, sobald eine neue Versionsnummer auf `main` landet.

## 1.0.0 – Grundlage
- Blöcke, signierte Transaktionen, Merkle Trees, Proof-of-Authority, vollständige Kettenprüfung.
- Verschlüsselte Wallets (Argon2id + AES-256-GCM), neue Einmal-Adresse pro Transaktion.
- SQLite-Speicher mit Migrationen, Backup und geprüftem Restore. Nur lesender Web-Explorer.
- (1.0 und 1.1 wurden gemeinsam als erste Version veröffentlicht.)
