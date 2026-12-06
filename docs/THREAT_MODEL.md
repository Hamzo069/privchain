# Threat Model (Stand 1.13)

## Schutzgüter
1. Integrität der Blockchain-Daten
2. Vertraulichkeit privater Schlüssel
3. Vertraulichkeit verschlüsselter Transaktionsinhalte
4. Unverknüpfbarkeit von Transaktionen und Identität (Pseudonymität)
5. Verfügbarkeit der lokalen Daten (Backup)

## Systemgrenze
Ohne aktiviertes Netzwerk: ein Rechner, ein Node, keine Verbindungen. Der Explorer lauscht nur auf 127.0.0.1.
Mit aktiviertem Netzwerk (Opt-in): Verbindungen zu Peers **ausschließlich über Tor-Onion-Services**.
Ausgehende Verbindungen außerdem nur nach Zustimmung oder auf ausdrücklichen Klick (Updates, OpenTimestamps,
Bitcoin-Prüfung) und wenn eine externe App mit API-Schlüssel eine Bitcoin-Verankerung anfordert (OpenTimestamps).
OpenTimestamps läuft in der App bei eingeschaltetem Netzwerk über Tor, sonst direkt.

## Angreifer und Bewertung

| # | Angreifer / Risiko | Status | Maßnahme / Grenze |
|---|---|---|---|
| 1 | Netzwerkbeobachter | geschützt (Peers) / **nicht** (Opt-in-Dienste) | Peer-Verkehr läuft nur über Tor (Ende-zu-Ende-verschlüsselt, Onion-Adressen statt IPs). Ein Beobachter sieht nur, *dass* Tor genutzt wird. OpenTimestamps-Kalender fragt die App bei eingeschaltetem Netzwerk über Tor ab, jede Anfrage über eine eigene Tor-Verbindung. Ist Tor nicht bereit, bricht sie ab statt direkt zu verbinden. **Grenze:** Updates (GitHub), die Bitcoin-Prüfung (blockstream.info, mempool.space) und OpenTimestamps bei ausgeschaltetem Netzwerk (auch `privchain anchor` und `anchor-update`, die bei eingeschaltetem Netzwerk verweigern) laufen direkt über HTTPS. Beobachter und Dienst sehen deine IP-Adresse und den Zeitpunkt, die Explorer zusätzlich die Blocknummer. Diese Aufrufe gibt es nur nach Zustimmung bzw. Klick, OpenTimestamps außerdem auf Anfrage einer externen App mit API-Schlüssel. |
| 2 | Betreiber anderer Nodes | geschützt (Integrität) / teilweise (Verfügbarkeit) | Jeder empfangene Block wird vollständig geprüft (Signatur des Erstellers, Hash-Kette, Kontostände, Zertifikatsregeln), ein böser Peer kann nichts Ungültiges einschleusen. Er kann Blöcke **zurückhalten**. Er sieht, welche Transaktionen ein Node ihm schickt, aber nicht dessen IP. Seit 1.12 kommt jede Transaktion einzeln, nach 5–60 s Zufallspause und über eine eigene Tor-Verbindung, nicht mehr gebündelt nach jedem Abgleich. Er erfährt weder App-Version noch Uhrzeit des Nodes (`/p2p/info` ohne Version, Antworten ohne `Date`-Header). Er kennt die Blockchain-Inhalte, die ohnehin öffentlich für alle Teilnehmer sind. |
| 3 | Zugriff auf Netzwerkverkehr | geschützt | Tor verschlüsselt, die Onion-Adresse authentifiziert die Gegenstelle (kein MITM ohne den privaten Onion-Schlüssel). Explorer: Host-Header-Prüfung, strikte CSP. Lokaler P2P-Server nur auf loopback. |
| 4 | Zugriff auf die lokale Datenbank | **teilweise** | **Lesen:** Klartext-Payloads, Zeitstempel und Public Keys sind sichtbar. Verschlüsselte Payloads nicht. **Schreiben:** jede Änderung wird von `validate` erkannt. Ein kompletter Austausch der Blockchain wird durch den gepinnten Genesis-Hash erkannt. |
| 5 | Malware auf dem PC | **nicht abgedeckt** | Malware mit Benutzerrechten kann Tastatureingaben (Passwörter) mitlesen und dann Schlüssel nutzen. Keine Software auf demselben Konto kann das verhindern. Gegenmaßnahmen: aktuelles System, separates Benutzerkonto, künftig Hardware-Wallet-Anbindung. |
| 6 | Kompromittierte Wallet-Datei | geschützt, so gut wie das Passwort | Argon2id (64 MiB, t=3) + AES-256-GCM. Auch Adressen und Labels sind verschlüsselt. Schutz hängt an der Passwortstärke (min. 8 Zeichen erzwungen, lange Passphrase empfohlen). |
| 7 | Korrelation von Transaktionen | reduziert | neue Einmal-Adresse pro Transaktion (Standard), zufällige Nonce. **Grenze:** Zeitpunkt, Block, Inhalt und Schreibstil können trotzdem verknüpfen. |
| 8 | Metadatenanalyse | reduziert | Zeitstempel nur sekundengenau, keine IP, keine Node-ID in Transaktionen, keine Logs. Payload-Größe ist sichtbar, auch bei Verschlüsselung. |
| 9 | Identitätsverknüpfung | reduziert | keine Namensfelder (strenge Feldvalidierung lehnt unbekannte Felder ab). Node-Schlüssel (Authority) und Nutzer-Wallet sind getrennt. **Grenze:** Was der Nutzer in `--text` schreibt, steht dauerhaft in der Blockchain. |
| 10 | Manipulation von Blockchain-Daten | geschützt | Hash-Kette, Merkle Root, Ed25519-Signaturen, Genesis-Pin. Getestet in `tests/test_chain.py`. |
| 11 | Kompromittierter Schlüssel | teilweise | **Nutzerschlüssel:** Einmal-Schlüssel begrenzen den Schaden auf eine Transaktion. **Node-Schlüssel:** Angreifer kann neue Blöcke signieren. Abhilfe bisher: Passwort ändern und aus einem Backup prüfen. Das Wallet-Passwort allein reicht nicht, um über die Wörter an den Node-Schlüssel zu kommen. Echte Rotation und Widerruf brauchen Multi-Authority-Konsens (Phase 5). |
| 12 | Supply Chain | minimiert | drei Laufzeitabhängigkeiten (`cryptography`, `opentimestamps`, `mnemonic`), dazu `pywebview` nur in der Desktop-App und Tor (signaturgeprüft) nur im Windows-Installer. Explorer ohne CDN, Fonts oder externe Skripte. Updates nur signiert und nach Zustimmung. Signatur-Secret nur im isolierten Signier-Job, Actions per Commit-SHA, Build- und CI-Abhängigkeiten mit Hashes, Tor und Inno Setup mit fester Version und SHA-256 gepinnt (siehe SUPPLY_CHAIN.md). **Grenze:** Wer das GitHub-Konto mit dem Signatur-Secret übernimmt, kann Updates signieren, deshalb 2FA. Siehe SECURITY.md. |
| 13 | Wiederholung auf einer anderen Blockchain (Replay) | geschützt (v2) / **nicht** (v1) | Transaktionen v2 signieren den Genesis-Hash mit. Eine Kopie ist auf jeder anderen PrivChain-Blockchain ungültig. **Grenze:** v1-Transaktionen (von Teilnehmern mit 1.8–1.11) werden weiter angenommen und sind auf anderen Blockchains wiederholbar (Entscheidung U9, Ablehnung neuer v1 frühestens in 1.13). |
| 14 | Vorweggenommenes Zertifikat (Front-Running) | geschützt (v2) | Der Fingerabdruck v2 enthält den Schlüssel des Ausstellers. Wer einen ausstehenden Fingerabdruck kopiert und unter eigenem Schlüssel einreicht, erzeugt einen eigenen, nutzlosen Eintrag. Das echte Zertifikat wird trotzdem registriert und `verify` nennt den echten Aussteller. Zertifikate v1 bleiben global eindeutig wie bisher. |
| 15 | Zugriff auf Datenordner oder Backup (Peer-Liste) | **nicht geschützt** | Die Peers (Onion-Adressen) stehen im Klartext in `node.json` (`peers`), geschrieben beim Beitreten und bei „Peer hinzufügen“. `node.json` ist in jedem manuellen und automatischen Backup. Wer Ordner oder Backup sieht, weiß, mit welchen Nodes dieser Node spricht. Seit 1.13 enthält jedes Backup auch `tor/hs`, den privaten Schlüssel der Onion-Adresse (unverschlüsselt, wie im Datenordner): Wer ihn hat, kann unter dieser Adresse auftreten, solange der echte Node offline ist. Nicht verschlüsselt, weil der Abgleich im Hintergrund auch bei gesperrter Wallet laufen muss (Entscheidung U4). Abhilfe: Festplattenverschlüsselung, Backups nur auf verschlüsselten Datenträgern. |
| 16 | Spam über das P2P-Netz | reduziert | Pro Tor-Verbindung höchstens 10 angenommene Transaktionen pro Minute, insgesamt höchstens 60. Der Onion-Service gibt dafür die Circuit-ID weiter (`HiddenServiceExportCircuitID`), höchstens 32 Streams pro Circuit. **Grenze:** Ein Angreifer kann neue Circuits öffnen. Das Limit pro Circuit verhindert nur, dass ein einzelner Peer alle anderen aussperrt. Die echte Grenze sind die 60 pro Minute und `MAX_MEMPOOL`. |

## Netzwerk
- **Rollen:** Nur der im Genesis-Block eingetragene Ersteller erzeugt Blöcke (PoA). Teilnehmer replizieren und leiten
  eigene Transaktionen weiter. Ein Teilnehmer kann keine Blöcke fälschen. Der Ersteller kann Transaktionen ignorieren
  (Zensur) und muss online sein, damit Transaktionen bestätigt werden. Abhilfe: mehrere Authorities (Multi-Authority-PoA, siehe Roadmap im README).
- **Erstkontakt (Trust on first use):** Beim Beitreten wird der Genesis-Hash angezeigt und muss außerhalb der App
  verglichen werden. Danach ist er gepinnt, eine untergeschobene andere Blockchain wird bei jedem Abgleich erkannt.
  Seit 1.13 sperrt der Node alle Schreibaktionen, bis der Nutzer den Hash bestätigt (`join_pending` in `node.json`,
  übersteht einen Neustart). **Grenze:** Die App kann nicht prüfen, ob wirklich verglichen wurde.
- **Onion-Adresse:** Sie ist an den Node gebunden (Schlüssel im Datenordner unter `tor/`), nicht an eine Person.
  Wer sie kennt, kann die (öffentlichen) Blöcke abrufen und Transaktionen einreichen, nichts weiter.
  Seit 1.12 veröffentlicht nur der Ersteller einen Onion-Service, Teilnehmer nur mit `publish_onion: true` (Schalter
  „Für andere Teilnehmer erreichbar“). Teilnehmer ohne Onion-Service sind für niemanden erreichbar, auch nicht für andere
  Teilnehmer (Entscheidung U6). Ausschalten behält den Schlüssel unter `tor/hs`, wieder einschalten ergibt dieselbe Adresse.
- **Weiterleitung eigener Transaktionen:** Jede ausstehende Transaktion geht einzeln an jeden Peer, nach einer
  zufälligen Pause von 5–60 s (CSPRNG) und über eine eigene Tor-Verbindung (neue SOCKS-Zugangsdaten, Tor trennt die
  Circuits). Nach „angenommen“, „schon bekannt“ oder einer Ablehnung (4xx außer 429) geht sie an diesen Peer nicht noch
  einmal. Netzwerkfehler, 429 und 5xx wiederholt die App beim nächsten Durchlauf. Der Zustand liegt nur im
  Arbeitsspeicher. **Grenze:** Die Pausen erschweren die Zuordnung über Zeitpunkte, verhindern sie aber nicht. Ein
  Peer, der eine Transaktion als Erster bekommt, kann weiter vermuten, dass sie vom sendenden Node stammt.
- **Protokollversion:** 1.12 spricht Protokoll 2 (Header `X-PrivChain-Protocol: 2`). Nodes mit 1.8–1.11 (Protokoll 1)
  bekommen weiter Blöcke, bis der erste Block eine Transaktion v2 enthält. Danach antwortet der Server mit 426
  „Teilnehmer muss aktualisieren“. Transaktionen v2 gehen nicht an Peers mit Protokoll 1, die Seite Netzwerk zeigt
  dann „Teilnehmer muss aktualisieren“. Deshalb aktualisiert der Ersteller zuerst.
- **Abweichende Kette:** Hat ein Peer bei derselben Höhe einen anderen Block als dieser Node, meldet der Abgleich
  „Abweichende Kette“ (`ForkConflict`) und markiert den Peer. Die App wechselt nicht selbst: Bei einer Authority heißt
  das, dass ein Backup zurückgespielt wurde oder zwei Rechner den Ersteller-Schlüssel nutzen. Der Nutzer entscheidet.
- **Missbrauch:** Größenlimits (Transaktion ≤ 32 KiB, Block ≤ 4 MiB, Antworten ≤ 8 MiB), Mempool-Obergrenze (5000),
  nur gültige Transaktionen werden angenommen. Außerdem: höchstens 60 eingehende Transaktionen pro Minute (10 je
Tor-Verbindung),
  Mempool-Einträge verfallen nach 24 h, Host-Header-Prüfung, 30 s Timeout, höchstens 32 gleichzeitige Verbindungen.
  Ein Peer, der ungültige oder unpassende Daten schickt, beendet nur den Abgleich mit ihm (`PeerError`).
- **Grenze:** Zeitliche Muster (wann ein Node online ist, wann Transaktionen auftauchen) können Rückschlüsse erlauben.
  Tor schützt die IP, nicht das Verhalten.

## Notarisierung
- Seit 1.12 steht in der Blockchain nur `commit = SHA-256("privchain/notary/v2" ‖ Salt ‖ Datei-Hash)` mit 128 Bit
  Zufall. Wer eine bekannte Datei hat (z. B. ein öffentliches Formular), findet sie ohne den Salt nicht in der Blockchain.
  Der Salt liegt lokal in `notary/<datei-hash>.json` (auch im Backup) und im Nachweis (PDF-Zeile „Salt“, `… - Nachweis.json`).
- **Folge für Dritte:** Auf dem eigenen Node genügt die Datei. Auf jedem anderen Node braucht die Prüfung Datei **und**
  Salt (`privchain verify --salt`, App-Feld „Salt aus dem Nachweis“, `GET /ext/v1/notary/<sha>?salt=`). Wer den Nachweis
  verliert und nicht mehr an den Node des Notarisierenden kommt, kann die Notarisierung nicht mehr belegen.
  Den Salt gibt es immer, eine Option ohne Salt nicht (Entscheidung U1).
- Notarisierungen von vor 1.12 speichern den bloßen SHA-256 der Datei. **Wer dieselbe Datei hat**, kann bei ihnen weiter
  prüfen, ob und wann sie notarisiert wurde.
- Der Hash wird im App-Fenster (WebCrypto) bzw. lokal in der CLI berechnet. Die Datei wird nie übertragen.
- **Beweiskraft:** Mit nur einem Node sind die Zeitstempel selbst ausgestellt. Gegen Rückdatierung hilft die
  optionale **Bitcoin-Verankerung über OpenTimestamps**.
- **OpenTimestamps:** nur auf ausdrücklichen Klick bzw. Befehl oder wenn eine externe App mit API-Schlüssel
  `POST /ext/v1/notarize` mit `"bitcoin": true` sendet. Gesendet wird `SHA-256(datei_hash ‖ 128-Bit-Zufall)`,
  wie beim Referenz-Client. Die Kalender können also nicht prüfen, ob eine bekannte Datei verankert wurde, und zwei
  Verankerungen sind nicht verknüpfbar. Sie sehen die IP-Adresse. Beim Aktualisieren werden nur die drei fest
  eingebauten Kalender kontaktiert, nie URLs aus einer Nachweis-Datei (kein SSRF, kein Tracking über präparierte Nachweise).
  Die Blockheader prüft die App auf Klick selbst (nächster Punkt), unabhängig davon ist die `.ots`-Datei mit jedem
  OpenTimestamps-Werkzeug prüfbar.

- **Eigene Bitcoin-Prüfung:** nur auf Klick. Header von blockstream.info **und** mempool.space müssen
  identisch sein, dazu Blockhash, Mindest-Proof-of-Work und Merkle-Wurzel des Nachweises. Die Explorer sehen IP-Adresse und Blocknummer.
  Aus der Blocknummer lässt sich grob ableiten, wann verankert wurde, aber nicht was.

## Token
- Kontostände und Beträge sind für jeden mit Zugriff auf die Blockchain sichtbar. Neue Empfangsadressen pro Zahlung
  erschweren die Verknüpfung über Zahlungen hinweg.
- Überweisungen v2 haben 1–8 Absender- und 1–8 Empfänger-Adressen in zufälliger Reihenfolge. Jede Absender-Adresse wird
  ganz ausgegeben, der Rest geht als gewöhnliche Ausgabe an eine neue eigene Adresse. Ein Feld `change` gibt es nicht
  mehr. **Grenze:** Alle Absender-Adressen einer Überweisung gehören erkennbar derselben Wallet (Common-Input-Heuristik,
  Entscheidung U7). In 1.11 war das nicht besser, dort gingen gleichzeitig mehrere Überweisungen an denselben
  Empfänger. Bei zwei Ausgaben lässt sich der Rest oft über runde Beträge erraten. Überweisungen v1 in älteren Blöcken
  nennen die Wechselgeld-Adresse weiter im Feld `change`. Abhilfe wären vertrauliche Beträge (Confidential Transactions,
  siehe Tabelle unten).
- Kein Geldwert und keine Börse. Mit einem einzigen Node ist der Betreiber die alleinige Instanz.

## Zertifikate
- Kein Klartext in der Blockchain: nur `SHA-256("privchain/cert/v2" ‖ Aussteller-Schlüssel ‖ kanonischer Inhalt mit
  128-Bit-Salt)` (v1 ohne Aussteller-Schlüssel). Ohne die Zertifikats-Datei lässt sich weder der Inhalt ermitteln noch
  ein vermuteter Name bestätigen.
- Zertifikatsdateien v2 (`version: 2`, mit `issuer_public_key`) prüft nur PrivChain 1.12 oder neuer. Ein Node mit 1.11
  meldet sie als unbekannt.
- Alle Zertifikate eines Ausstellers sind über die Aussteller-Adresse verknüpfbar. Das ist gewollt (Zuordenbarkeit).
- Wer die Zertifikats-Datei hat, kennt Name und Inhalt. Sie ist so vertraulich wie ein Papierzertifikat.
- Ein Angreifer kann einen beliebigen Ausstellernamen eintragen. Schutz bietet nur der Abgleich der Aussteller-Adresse.

### Löschkonzept
- **Blockchain:** Dort stehen nur Fingerabdruck und Aussteller-Adresse. Kein Name, kein Titel, keine Details. Ohne Inhalt
  und Salt lässt sich der Fingerabdruck keiner Person zuordnen, auch nicht vom Aussteller, sobald er die Zertifikatsdatei
  gelöscht hat. Einträge in der Blockchain lassen sich nicht löschen, nur widerrufen.
- **Vollständiges Zertifikat (Namen, Details, Salt):** entsteht nur einmal beim Ausstellen, als
  `Zertifikat <Titel> <Anfang der Transaktions-ID>.json` und `.pdf` in `Dokumente/PrivChain Nachweise`, und als Antwort an
  den Aufrufer (App, externe App). Diese Dateien sind für den Empfänger. Danach kann die App das PDF nicht neu erzeugen.
- **Lokale Liste (`data/certs/<tx>.json`):** enthält seit 1.12 nur Titel, Datum, Transaktions-ID, Fingerabdruck und
  Aussteller-Adresse. Keine Namen, keine Details, kein Salt.
- **Alte Kopien (vor 1.12):** enthalten das vollständige Zertifikat. Die App löscht sie nicht automatisch, sondern zeigt
  sie als „alte Kopie mit Namen“ an (Entscheidung U5).
- **„Lokale Kopie löschen“:** kürzt eine alte Kopie auf den reduzierten Eintrag. Der reduzierte Eintrag bleibt immer, er
  enthält keine personenbezogenen Daten und wird zum Widerrufen gebraucht. Außerdem löscht der Knopf die Dateien
  (`.json` und gleichnamige `.pdf`) direkt im Ordner `PrivChain Nachweise`, deren JSON genau diese Transaktion nennt.
  Andere Dateien bleiben, ebenso weitergegebene oder verschobene Kopien. Kein Passwort nötig, in der Blockchain ändert
  sich nichts.
- **Backups:** Jedes Backup kopiert `data/certs`. Backups von vor 1.12 enthalten deshalb weiter die vollständigen alten
  Kopien mit Namen und Salt. Automatische Backups verschwinden nach 10 Läufen (`AUTO_BACKUP_KEEP`), manuelle löscht der
  Nutzer selbst.
- **Vollständig gelöscht** ist ein Zertifikat erst, wenn Aussteller und Empfänger ihre Zertifikatsdatei gelöscht haben
  und kein altes Backup sie mehr enthält.

## Entwicklermodus
Im Entwicklermodus merkt sich die laufende App das Wallet- und/oder Node-Passwort, damit Schreibaktionen nicht jedes
Mal danach fragen. Jedes Passwort wird vor dem Merken am echten Schlüssel geprüft. Es liegt **nur im Arbeitsspeicher**
des App-Prozesses: nie auf der Festplatte, in `node.json`, Backups, Logs, Fehlermeldungen oder API-Antworten, und der
Browser bekommt es nie zurück. Es gibt keine Zeitgrenze. Gelöscht wird es durch „Sperren“ oder durch Beenden der App.
**Risiko:** Solange der Modus an ist, kann **jeder, der das offene App-Fenster bedienen kann**, ohne Passwort
Transaktionen senden, Blöcke erzeugen, Token und Zertifikate ausstellen, die Wiederherstellungswörter anzeigen und
sogar das Passwort ändern. Mit API-Schlüssel schreiben auch externe Apps ohne Passwortabfrage (nächster Abschnitt). Malware mit Benutzerrechten (Risiko 5) kann das Passwort zudem aus dem Prozessspeicher
lesen. Python kann Zeichenketten nicht sicher überschreiben, Kopien können bis zur Wiederverwendung des Speichers im
RAM bleiben (auch nach „Sperren“). Deshalb: nur zum Entwickeln und Testen, nicht mit echten Werten, und vor dem
Verlassen des Rechners sperren.

## API-Schlüssel für externe Apps und automatische Blöcke
Ein in den Einstellungen erzeugter API-Schlüssel (`pck_…`) öffnet eine kleine Schnittstelle nur auf `127.0.0.1`
(Standard-Port 8766). Die App speichert nur den SHA-256 des Schlüssels, angezeigt wird er genau einmal. **Risiko:**
Jedes Programm **auf diesem PC**, das den Schlüssel kennt, kann, solange der Entwicklermodus mit gemerktem
Wallet-Passwort aktiv ist, ohne weitere Rückfrage Zertifikate ausstellen und widerrufen und Datei-Hashes notarisieren. Mit `"bitcoin": true`
löst es zusätzlich eine Bitcoin-Verankerung aus: Die drei OpenTimestamps-Kalender bekommen einen verschleierten Wert
und sehen deine IP-Adresse, ohne dass du klickst.
Ohne gemerktes Passwort antwortet die Schnittstelle bei Schreibaktionen nur mit „locked“; Passwörter nimmt sie nie an.
Aus dem Netz ist sie nicht erreichbar (nur Loopback, Host-Prüfung, kein CORS). Malware mit Benutzerrechten kann den
Schlüssel aus der Konfiguration der externen App lesen (Risiko 5). Löschen des Schlüssels beendet den Server sofort,
neu erzeugen macht den alten ungültig. **Automatische Blöcke** erzeugt die App nur, wenn die Einstellung an ist, dieser
Rechner der Ersteller ist und das Node-Passwort im Entwicklermodus gemerkt ist, höchstens einmal pro Minute.

## Wiederherstellungswörter
- Sie sind ein vollwertiger Schlüssel. Wer sie sieht, kann alle abgeleiteten Schlüssel nutzen. Sie werden nie im
  Klartext gespeichert (nur im verschlüsselten Wallet) und nur nach Passworteingabe angezeigt. Beim Ersteller sind
  beide Passwörter nötig, weil aus den Wörtern auch der Node-Schlüssel folgt.
- Malware, die den Bildschirm mitliest, während die Wörter angezeigt werden, kann sie stehlen (siehe Angreifer 5).

## Was an Anonymität erreichbar ist und was nicht

**Erreicht:** Pseudonymität. Transaktionen tragen keine Namen. Standardmäßig hat jede Transaktion einen eigenen,
nicht wiederverwendeten Schlüssel. Die Wallet-Datei verrät nicht, welche Adressen zusammengehören.
Verschlüsselte Payloads sind ohne Passphrase nicht lesbar.

**Nicht erreicht und nicht versprochen:**
- **Keine absolute Anonymität.** Inhalte, Zeitpunkte und Größen bleiben sichtbar und können korreliert werden.
- Bei einem einzelnen Node ist der Betreiber der Urheber aller Blöcke.
- Wer die Wallet-Datei **und** das Passwort hat, sieht alle eigenen Adressen.
- Daten in einer Blockchain sind praktisch **nicht löschbar**. Personenbezogene Daten gehören nicht hinein,
  auch nicht verschlüsselt (Verschlüsselung kann in Zukunft gebrochen werden, z. B. durch schwache Passphrasen).
- Im Netzwerk schützt Tor die IP-Adresse. Zufällige Pausen und getrennte Tor-Verbindungen verwischen zeitliche Muster,
  verbergen sie aber nicht. Ein Dandelion++-artiges Weiterleitungsverfahren gibt es nicht. Updates und Bitcoin-Prüfung
  sehen immer die IP, OpenTimestamps nur bei ausgeschaltetem Netzwerk.
- Die Peer-Liste in `node.json` und in Backups zeigt, mit wem dieser Node spricht (Risiko 15).

## Bewertung künftiger Privacy-Technologien (Phase 6)
| Technologie | Nutzen | Risiko / Aufwand | Empfehlung |
|---|---|---|---|
| Tor-Transport | verbirgt IP-Adressen | gering, etablierte Software | ✅ umgesetzt (I2P nicht geplant) |
| Dandelion++ | erschwert Ursprungsbestimmung | mittel | offen. 1.12 hat nur Zufallspausen und getrennte Tor-Verbindungen. |
| Confidential Transactions (Pedersen + Bulletproofs) | verbirgt Beträge | hoch | offen. Nur mit auditierten Bibliotheken (z. B. dalek). |
| zk-SNARKs/STARKs | Nachweise ohne Offenlegung | sehr hoch, Trusted Setup bzw. Performance | nur für klar definierte Nachweise. Bibliotheken: arkworks, halo2. |
| Selektive Offenlegung (BBS+ / SD-JWT) | Identitätsnachweise | mittel | mit Identity-Phase |
| Ring-/Stealth-Adressen | Empfänger-Unverknüpfbarkeit | hoch | offen |
