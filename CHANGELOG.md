# Änderungen

Alle Versionen von PrivChain, die neueste oben. Die Desktop-App holt Updates nur, wenn du es erlaubt hast
(siehe [README](README.md#automatische-updates)).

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
