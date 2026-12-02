# Threat Model (v1.0)

## Schutzgüter
1. Integrität der Blockchain-Daten
2. Vertraulichkeit privater Schlüssel
3. Vertraulichkeit verschlüsselter Transaktionsinhalte
4. Unverknüpfbarkeit von Transaktionen und Identität (Pseudonymität)
5. Verfügbarkeit der lokalen Daten (Backup)

## Systemgrenze
Ohne aktiviertes Netzwerk: ein Rechner, ein Node, keine Verbindungen. Der Explorer lauscht nur auf 127.0.0.1.
Mit aktiviertem Netzwerk (ab 1.8, Opt-in): Verbindungen zu Peers **ausschließlich über Tor-Onion-Services**.
Ausgehende Verbindungen außerdem nur auf ausdrücklichen Klick (Updates, OpenTimestamps, Bitcoin-Prüfung).

## Angreifer und Bewertung

| # | Angreifer / Risiko | v1-Status | Maßnahme / Grenze |
|---|---|---|---|
| 1 | Netzwerkbeobachter | geschützt | Peer-Verkehr läuft nur über Tor (Ende-zu-Ende-verschlüsselt, Onion-Adressen statt IPs). Ein Beobachter sieht nur, *dass* Tor genutzt wird. |
| 2 | Betreiber anderer Nodes | geschützt (Integrität) / teilweise (Verfügbarkeit) | Jeder empfangene Block wird vollständig geprüft (Signatur des Erstellers, Hash-Kette, Kontostände, Zertifikatsregeln), ein böser Peer kann nichts Ungültiges einschleusen. Er kann Blöcke **zurückhalten**. Er sieht, welche Transaktionen ein Node ihm schickt, aber nicht dessen IP. Er kennt die Blockchain-Inhalte, die ohnehin öffentlich für alle Teilnehmer sind. |
| 3 | Zugriff auf Netzwerkverkehr | geschützt | Tor verschlüsselt, die Onion-Adresse authentifiziert die Gegenstelle (kein MITM ohne den privaten Onion-Schlüssel). Explorer: Host-Header-Prüfung, strikte CSP. Lokaler P2P-Server nur auf loopback. |
| 4 | Zugriff auf die lokale Datenbank | **teilweise** | **Lesen:** Klartext-Payloads, Zeitstempel und Public Keys sind sichtbar. Verschlüsselte Payloads nicht. **Schreiben:** jede Änderung wird von `validate` erkannt. Ein kompletter Austausch der Kette wird durch den gepinnten Genesis-Hash erkannt. |
| 5 | Malware auf dem PC | **nicht abgedeckt** | Malware mit Benutzerrechten kann Tastatureingaben (Passwörter) mitlesen und dann Schlüssel nutzen. Keine Software auf demselben Konto kann das verhindern. Gegenmaßnahmen: aktuelles System, separates Benutzerkonto, künftig Hardware-Wallet-Anbindung. |
| 6 | Kompromittierte Wallet-Datei | gut geschützt | Argon2id (64 MiB, t=3) + AES-256-GCM. Auch Adressen und Labels sind verschlüsselt. Schutz hängt an der Passwortstärke (min. 8 Zeichen erzwungen, lange Passphrase empfohlen). |
| 7 | Korrelation von Transaktionen | reduziert | neue Einmal-Adresse pro Transaktion (Standard), zufällige Nonce. **Grenze:** Zeitpunkt, Block, Inhalt und Schreibstil können trotzdem verknüpfen. |
| 8 | Metadatenanalyse | reduziert | Zeitstempel nur sekundengenau, keine IP, keine Node-ID in Transaktionen, keine Logs. Payload-Größe ist sichtbar, auch bei Verschlüsselung. |
| 9 | Identitätsverknüpfung | reduziert | keine Namensfelder (strenge Feldvalidierung lehnt unbekannte Felder ab). Node-Schlüssel und Nutzer-Wallet sind getrennt. **Grenze:** Was der Nutzer in `--text` schreibt, steht dauerhaft in der Kette. |
| 10 | Manipulation von Blockchain-Daten | geschützt | Hash-Kette, Merkle Root, Ed25519-Signaturen, Genesis-Pin. Getestet in `tests/test_chain.py`. |
| 11 | Kompromittierter Schlüssel | teilweise | **Nutzerschlüssel:** Einmal-Schlüssel begrenzen den Schaden auf eine Transaktion. **Authority-Schlüssel:** Angreifer kann neue Blöcke signieren. Abhilfe in v1: Passwort ändern und aus einem Backup prüfen. Echte Rotation und Widerruf brauchen Multi-Authority-Konsens (Phase 5). |
| 12 | Supply Chain | minimiert | genau eine Laufzeitabhängigkeit (`cryptography`, PyCA, OpenSSL), dazu `pywebview` nur in der Desktop-App. Explorer ohne CDN, Fonts oder externe Skripte. Updates nur signiert und nach Zustimmung. **Grenze:** Wer das GitHub-Konto mit dem Signatur-Secret übernimmt, kann Updates signieren, deshalb 2FA. Siehe SECURITY.md. |

## Netzwerk (ab 1.8)
- **Rollen:** Nur der im Genesis-Block eingetragene Ersteller erzeugt Blöcke (PoA). Teilnehmer replizieren und leiten
  eigene Transaktionen weiter. Ein Teilnehmer kann keine Blöcke fälschen. Der Ersteller kann Transaktionen ignorieren
  (Zensur) und muss online sein, damit Transaktionen bestätigt werden. Abhilfe: mehrere Authorities (Nr. 2).
- **Erstkontakt (Trust on first use):** Beim Beitreten wird der Genesis-Hash angezeigt und muss außerhalb der App
  verglichen werden. Danach ist er gepinnt, eine untergeschobene andere Kette wird bei jedem Abgleich erkannt.
- **Onion-Adresse:** Sie ist an den Node gebunden (Schlüssel im Datenordner unter `tor/`), nicht an eine Person.
  Wer sie kennt, kann die (öffentlichen) Blöcke abrufen und Transaktionen einreichen, nichts weiter.
- **Missbrauch:** Größenlimits (Transaktion ≤ 32 KiB, Antworten ≤ 8 MiB), Mempool-Obergrenze (5000), nur gültige
  Transaktionen werden angenommen.
- **Grenze:** Zeitliche Muster (wann ein Node online ist, wann Transaktionen auftauchen) können Rückschlüsse erlauben.
  Tor schützt die IP, nicht das Verhalten.

## Notarisierung
- Gespeichert wird nur SHA-256 der Datei. Ohne die Datei lässt sich der Inhalt nicht ermitteln.
  **Wer dieselbe Datei hat**, kann aber prüfen, ob und wann sie notarisiert wurde.
- Der Hash wird im App-Fenster (WebCrypto) bzw. lokal in der CLI berechnet. Die Datei wird nie übertragen.
- **Beweiskraft:** Mit nur einem Node sind die Zeitstempel selbst ausgestellt. Gegen Rückdatierung hilft die
  optionale **Bitcoin-Verankerung über OpenTimestamps** (ab 1.3).
- **OpenTimestamps:** nur auf ausdrücklichen Klick bzw. Befehl. Gesendet wird `SHA-256(datei_hash ‖ 128-Bit-Zufall)`,
  wie beim Referenz-Client. Die Kalender können also nicht prüfen, ob eine bekannte Datei verankert wurde, und zwei
  Verankerungen sind nicht verknüpfbar. Sie sehen die IP-Adresse. Beim Aktualisieren werden nur die drei fest
  eingebauten Kalender kontaktiert, nie URLs aus einer Nachweis-Datei (kein SSRF, kein Tracking über präparierte Nachweise).
  Grenze: Die App prüft die Bitcoin-Blockheader nicht selbst, das leistet die unabhängige Prüfung der `.ots`-Datei.

- **Eigene Bitcoin-Prüfung:** nur auf Klick. blockstream.info und mempool.space sehen IP-Adresse und Blocknummer.
  Aus der Blocknummer lässt sich grob ableiten, wann verankert wurde, aber nicht was.

## Token
- Kontostände und Beträge sind für jeden mit Zugriff auf die Kette sichtbar. Wechselgeld-Adressen und neue Empfangsadressen
  pro Zahlung erschweren die Verknüpfung, verhindern sie aber nicht: Wer Beträge und Zeitpunkte vergleicht, kann
  Zusammenhänge erraten. Abhilfe wären vertrauliche Beträge (Nr. 9 auf der Liste).
- Kein Geldwert und keine Börse. Mit einem einzigen Node ist der Betreiber die alleinige Instanz.

## Zertifikate
- Kein Klartext in der Kette: nur `SHA-256(Domäne ‖ kanonischer Inhalt mit 128-Bit-Zufall)`. Ohne die Zertifikats-Datei
  lässt sich weder der Inhalt ermitteln noch ein vermuteter Name bestätigen.
- Alle Zertifikate eines Ausstellers sind über die Aussteller-Adresse verknüpfbar. Das ist gewollt (Zuordenbarkeit).
- Wer die Zertifikats-Datei hat, kennt Name und Inhalt. Sie ist so vertraulich wie ein Papierzertifikat.
- Ein Angreifer kann einen beliebigen Ausstellernamen eintragen. Schutz bietet nur der Abgleich der Aussteller-Adresse.

## Wiederherstellungs-Wörter
- Sie sind ein vollwertiger Schlüssel. Wer sie sieht, kann alle abgeleiteten Schlüssel nutzen. Sie werden nie im
  Klartext gespeichert (nur im verschlüsselten Wallet) und nur nach Passworteingabe angezeigt.
- Malware, die den Bildschirm mitliest, während die Wörter angezeigt werden, kann sie stehlen (siehe Angreifer 5).

## Was an Anonymität erreichbar ist und was nicht

**Erreicht:** Pseudonymität. Transaktionen tragen keine Namen. Standardmäßig hat jede Transaktion einen eigenen,
nicht wiederverwendeten Schlüssel. Die Wallet-Datei verrät nicht, welche Adressen zusammengehören.
Verschlüsselte Payloads sind ohne Passphrase nicht lesbar.

**Nicht erreicht und nicht versprochen:**
- **Keine absolute Anonymität.** Inhalte, Zeitpunkte und Größen bleiben sichtbar und können korreliert werden.
- Bei einem einzelnen Node ist der Betreiber trivialerweise der Urheber aller Blöcke.
- Wer die Wallet-Datei **und** das Passwort hat, sieht alle eigenen Adressen.
- Daten in einer Blockchain sind praktisch **nicht löschbar**. Personenbezogene Daten gehören nicht hinein,
  auch nicht verschlüsselt (Verschlüsselung kann in Zukunft gebrochen werden, z. B. durch schwache Passphrasen).
- In einem künftigen Netzwerk verrät die IP-Adresse beim Senden mehr als jede Adresse in der Kette.
  Dagegen hilft erst ein Transport über Tor/I2P oder ein Dandelion++-artiges Weiterleitungsverfahren (Phase 6).

## Bewertung künftiger Privacy-Technologien (Phase 6)
| Technologie | Nutzen | Risiko / Aufwand | Empfehlung |
|---|---|---|---|
| Tor/I2P-Transport | verbirgt IP-Adressen | gering, etablierte Software | **als Erstes**, sobald Netzwerk existiert |
| Dandelion++ | erschwert Ursprungsbestimmung | mittel | mit Netzwerk-Phase |
| Confidential Transactions (Pedersen + Bulletproofs) | verbirgt Beträge | hoch, braucht Token-Modell | erst nach Token. Nur mit auditierten Bibliotheken (z. B. dalek). |
| zk-SNARKs/STARKs | Nachweise ohne Offenlegung | sehr hoch, Trusted Setup bzw. Performance | nur für klar definierte Nachweise. Bibliotheken: arkworks, halo2. |
| Selektive Offenlegung (BBS+ / SD-JWT) | Identitätsnachweise | mittel | mit Identity-Phase |
| Ring-/Stealth-Adressen | Empfänger-Unverknüpfbarkeit | hoch | prüfen, wenn Überweisungen existieren |
