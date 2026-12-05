# Threat Model (Stand 1.10)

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

## Angreifer und Bewertung

| # | Angreifer / Risiko | Status | Maßnahme / Grenze |
|---|---|---|---|
| 1 | Netzwerkbeobachter | geschützt (Peers) / **nicht** (Opt-in-Dienste) | Peer-Verkehr läuft nur über Tor (Ende-zu-Ende-verschlüsselt, Onion-Adressen statt IPs). Ein Beobachter sieht nur, *dass* Tor genutzt wird. **Grenze:** Updates (GitHub), OpenTimestamps-Kalender und die Bitcoin-Prüfung (blockstream.info, mempool.space) laufen direkt über HTTPS, nicht über Tor. Beobachter und Dienst sehen deine IP-Adresse und den Zeitpunkt, die Explorer zusätzlich die Blocknummer. Diese Aufrufe gibt es nur nach Zustimmung bzw. Klick, OpenTimestamps außerdem auf Anfrage einer externen App mit API-Schlüssel. |
| 2 | Betreiber anderer Nodes | geschützt (Integrität) / teilweise (Verfügbarkeit) | Jeder empfangene Block wird vollständig geprüft (Signatur des Erstellers, Hash-Kette, Kontostände, Zertifikatsregeln), ein böser Peer kann nichts Ungültiges einschleusen. Er kann Blöcke **zurückhalten**. Er sieht, welche Transaktionen ein Node ihm schickt, aber nicht dessen IP. Er kennt die Blockchain-Inhalte, die ohnehin öffentlich für alle Teilnehmer sind. |
| 3 | Zugriff auf Netzwerkverkehr | geschützt | Tor verschlüsselt, die Onion-Adresse authentifiziert die Gegenstelle (kein MITM ohne den privaten Onion-Schlüssel). Explorer: Host-Header-Prüfung, strikte CSP. Lokaler P2P-Server nur auf loopback. |
| 4 | Zugriff auf die lokale Datenbank | **teilweise** | **Lesen:** Klartext-Payloads, Zeitstempel und Public Keys sind sichtbar. Verschlüsselte Payloads nicht. **Schreiben:** jede Änderung wird von `validate` erkannt. Ein kompletter Austausch der Blockchain wird durch den gepinnten Genesis-Hash erkannt. |
| 5 | Malware auf dem PC | **nicht abgedeckt** | Malware mit Benutzerrechten kann Tastatureingaben (Passwörter) mitlesen und dann Schlüssel nutzen. Keine Software auf demselben Konto kann das verhindern. Gegenmaßnahmen: aktuelles System, separates Benutzerkonto, künftig Hardware-Wallet-Anbindung. |
| 6 | Kompromittierte Wallet-Datei | geschützt, so gut wie das Passwort | Argon2id (64 MiB, t=3) + AES-256-GCM. Auch Adressen und Labels sind verschlüsselt. Schutz hängt an der Passwortstärke (min. 8 Zeichen erzwungen, lange Passphrase empfohlen). |
| 7 | Korrelation von Transaktionen | reduziert | neue Einmal-Adresse pro Transaktion (Standard), zufällige Nonce. **Grenze:** Zeitpunkt, Block, Inhalt und Schreibstil können trotzdem verknüpfen. |
| 8 | Metadatenanalyse | reduziert | Zeitstempel nur sekundengenau, keine IP, keine Node-ID in Transaktionen, keine Logs. Payload-Größe ist sichtbar, auch bei Verschlüsselung. |
| 9 | Identitätsverknüpfung | reduziert | keine Namensfelder (strenge Feldvalidierung lehnt unbekannte Felder ab). Node-Schlüssel (Authority) und Nutzer-Wallet sind getrennt. **Grenze:** Was der Nutzer in `--text` schreibt, steht dauerhaft in der Blockchain. |
| 10 | Manipulation von Blockchain-Daten | geschützt | Hash-Kette, Merkle Root, Ed25519-Signaturen, Genesis-Pin. Getestet in `tests/test_chain.py`. |
| 11 | Kompromittierter Schlüssel | teilweise | **Nutzerschlüssel:** Einmal-Schlüssel begrenzen den Schaden auf eine Transaktion. **Node-Schlüssel:** Angreifer kann neue Blöcke signieren. Abhilfe bisher: Passwort ändern und aus einem Backup prüfen. Das Wallet-Passwort allein reicht nicht, um über die Wörter an den Node-Schlüssel zu kommen. Echte Rotation und Widerruf brauchen Multi-Authority-Konsens (Phase 5). |
| 12 | Supply Chain | minimiert | drei Laufzeitabhängigkeiten (`cryptography`, `opentimestamps`, `mnemonic`), dazu `pywebview` nur in der Desktop-App und Tor (signaturgeprüft) nur im Windows-Installer. Explorer ohne CDN, Fonts oder externe Skripte. Updates nur signiert und nach Zustimmung. Signatur-Secret nur im isolierten Signier-Job, Actions per Commit-SHA und Build-Abhängigkeiten auf exakte Versionen gepinnt. **Grenze:** Wer das GitHub-Konto mit dem Signatur-Secret übernimmt, kann Updates signieren, deshalb 2FA. Siehe SECURITY.md. |

## Netzwerk
- **Rollen:** Nur der im Genesis-Block eingetragene Ersteller erzeugt Blöcke (PoA). Teilnehmer replizieren und leiten
  eigene Transaktionen weiter. Ein Teilnehmer kann keine Blöcke fälschen. Der Ersteller kann Transaktionen ignorieren
  (Zensur) und muss online sein, damit Transaktionen bestätigt werden. Abhilfe: mehrere Authorities (Multi-Authority-PoA, siehe Roadmap im README).
- **Erstkontakt (Trust on first use):** Beim Beitreten wird der Genesis-Hash angezeigt und muss außerhalb der App
  verglichen werden. Danach ist er gepinnt, eine untergeschobene andere Blockchain wird bei jedem Abgleich erkannt.
- **Onion-Adresse:** Sie ist an den Node gebunden (Schlüssel im Datenordner unter `tor/`), nicht an eine Person.
  Wer sie kennt, kann die (öffentlichen) Blöcke abrufen und Transaktionen einreichen, nichts weiter.
- **Missbrauch:** Größenlimits (Transaktion ≤ 32 KiB, Block ≤ 4 MiB, Antworten ≤ 8 MiB), Mempool-Obergrenze (5000),
  nur gültige Transaktionen werden angenommen. Außerdem: höchstens 60 eingehende Transaktionen pro Minute,
  Mempool-Einträge verfallen nach 24 h, Host-Header-Prüfung, 30 s Timeout, höchstens 32 gleichzeitige Verbindungen.
  Ein Peer, der ungültige oder unpassende Daten schickt, beendet nur den Abgleich mit ihm (`PeerError`).
- **Grenze:** Zeitliche Muster (wann ein Node online ist, wann Transaktionen auftauchen) können Rückschlüsse erlauben.
  Tor schützt die IP, nicht das Verhalten.

## Notarisierung
- Gespeichert wird nur SHA-256 der Datei. Ohne die Datei lässt sich der Inhalt nicht ermitteln.
  **Wer dieselbe Datei hat**, kann aber prüfen, ob und wann sie notarisiert wurde.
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
  erschweren die Verknüpfung über Zahlungen hinweg. **Wechselgeld ist dagegen eindeutig verknüpft:** Eine Überweisung
  nennt die Wechselgeld-Adresse im Feld `change`, jeder sieht also, welche neue Adresse dem Absender gehört. Wer
  Beträge und Zeitpunkte vergleicht, kann weitere Zusammenhänge erraten. Abhilfe wären vertrauliche Beträge
  (Confidential Transactions, siehe Tabelle unten).
- Kein Geldwert und keine Börse. Mit einem einzigen Node ist der Betreiber die alleinige Instanz.

## Zertifikate
- Kein Klartext in der Blockchain: nur `SHA-256(Domäne ‖ kanonischer Inhalt mit 128-Bit-Zufall)`. Ohne die Zertifikats-Datei
  lässt sich weder der Inhalt ermitteln noch ein vermuteter Name bestätigen.
- Alle Zertifikate eines Ausstellers sind über die Aussteller-Adresse verknüpfbar. Das ist gewollt (Zuordenbarkeit).
- Wer die Zertifikats-Datei hat, kennt Name und Inhalt. Sie ist so vertraulich wie ein Papierzertifikat.
- Ein Angreifer kann einen beliebigen Ausstellernamen eintragen. Schutz bietet nur der Abgleich der Aussteller-Adresse.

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
- Im Netzwerk schützt Tor die IP-Adresse. Zeitliche Muster bleiben sichtbar, ein Dandelion++-artiges
  Weiterleitungsverfahren gibt es nicht. Die Opt-in-Dienste (Updates, OpenTimestamps, Bitcoin-Prüfung) sehen die IP, auch wenn eine externe App die
  Verankerung auslöst.

## Bewertung künftiger Privacy-Technologien (Phase 6)
| Technologie | Nutzen | Risiko / Aufwand | Empfehlung |
|---|---|---|---|
| Tor-Transport | verbirgt IP-Adressen | gering, etablierte Software | ✅ umgesetzt (I2P nicht geplant) |
| Dandelion++ | erschwert Ursprungsbestimmung | mittel | offen |
| Confidential Transactions (Pedersen + Bulletproofs) | verbirgt Beträge | hoch | offen. Nur mit auditierten Bibliotheken (z. B. dalek). |
| zk-SNARKs/STARKs | Nachweise ohne Offenlegung | sehr hoch, Trusted Setup bzw. Performance | nur für klar definierte Nachweise. Bibliotheken: arkworks, halo2. |
| Selektive Offenlegung (BBS+ / SD-JWT) | Identitätsnachweise | mittel | mit Identity-Phase |
| Ring-/Stealth-Adressen | Empfänger-Unverknüpfbarkeit | hoch | offen |
