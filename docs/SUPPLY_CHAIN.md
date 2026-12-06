# Lieferkette (Build und Release)

## Was fest gepinnt ist

| Baustein | Wo | Prüfung |
|---|---|---|
| GitHub Actions | `ci.yml`, `release.yml` | jede `uses:`-Zeile auf einen 40-stelligen Commit-SHA |
| Python-Pakete Tests | `packaging/ci-requirements.txt` | `pip install --require-hashes --no-deps`, Projekt danach mit `--no-build-isolation` |
| Python-Pakete Build | `packaging/build-requirements.txt` | dito, Windows-Wheels |
| Python-Pakete Signieren | `packaging/sign-requirements.txt` | dito, nur Binär-Wheels |
| Tor Expert Bundle | `release.yml` `TOR_VERSION` + `TOR_SHA256` | `sha256sum -c` **und** PGP-Signatur vom Tor-Browser-Entwicklerschlüssel `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` |
| Inno Setup | `release.yml` `INNO_VERSION` + `INNO_SHA256` | SHA-256 des offiziellen Installers, danach muss `ISCC.exe` genau die gepinnte Version melden. Eine vorinstallierte Kopie auf dem Runner wird nie benutzt. |

Steht ein Pin noch auf `UNPINNED` oder passt ein Hash nicht, bricht der Build ab. Es gibt keinen Rückfall auf
„neueste Version“ oder einen ungeprüften Download.

## Pins anheben

Immer auf einem eigenen Rechner, nie aus dem Workflow heraus. Hash und Signatur selbst prüfen, dann committen.

**Tor Expert Bundle**
1. Version wählen: aktuelle stabile Tor-Browser-Version unter <https://dist.torproject.org/torbrowser/>.
2. Laden: `tor-expert-bundle-windows-x86_64-<ver>.tar.gz` und `.asc` aus `https://dist.torproject.org/torbrowser/<ver>/`.
3. Signatur prüfen:
   `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org` und
   `gpg --verify <datei>.asc <datei>` – der Fingerprint muss `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` sein.
4. `sha256sum <datei>` und mit `sha256sums-signed-build.txt` im selben Verzeichnis vergleichen.
5. `TOR_VERSION` und `TOR_SHA256` in `release.yml` setzen.

Alte Versionen verschwinden von `dist.torproject.org`. Der Workflow lädt dann aus
`https://archive.torproject.org/tor-package-archive/torbrowser/<ver>/` (gleiche Datei, gleicher Hash, gleiche
Signatur). Trotzdem bei jedem Release prüfen, ob es eine neuere Tor-Version mit Sicherheitskorrekturen gibt.

**Inno Setup**
1. Version wählen unter <https://jrsoftware.org/isdl.php>.
2. `https://github.com/jrsoftware/issrc/releases/download/is-<ver mit _>/innosetup-<ver>.exe` (offizielle Releases des Inno-Setup-Autors) laden, `sha256sum` bilden. Die Datei ist von
   Jordan Russell Authenticode-signiert: unter Windows mit `Get-AuthenticodeSignature` prüfen.
3. `INNO_VERSION` (dreistellig, z. B. `6.4.3`) und `INNO_SHA256` setzen.

**Python-Pakete** – Befehl steht jeweils im Kopf der Requirements-Datei (`uv pip compile … --generate-hashes`).
Gleiche Versionen in `build-`, `ci-` und `sign-requirements.txt` halten.

## Authenticode (nur Analyse, nichts umgesetzt)

Heute ist nur das Update mit Ed25519 signiert (`tools/release_sign.py`, Schlüssel nur im Job `sign-and-publish`).
Der Installer selbst hat keine Authenticode-Signatur. Folge: Windows SmartScreen zeigt beim ersten Start
„Der Computer wurde durch Windows geschützt“ (unbekannter Herausgeber), bis die Datei genug Reputation hat.
Die Echtheit lässt sich nur über den SHA-256 auf der Release-Seite prüfen.

| Option | Kosten pro Jahr (Richtwert, vor Kauf prüfen) | Voraussetzungen | SmartScreen |
|---|---|---|---|
| OV-Zertifikat (Organization Validation) | ca. 200–500 € | geprüfte Firma oder Einzelperson (je nach CA); seit Juni 2023 Schlüssel nur noch auf Hardware (Token/HSM) oder Cloud-HSM der CA, Cloud-Signieren oft gegen Aufpreis (ca. 10–30 € pro Monat) | Reputation baut sich über Downloads auf, Warnung anfangs weiter |
| EV-Zertifikat (Extended Validation) | ca. 300–700 € | eingetragene Firma, strengere Prüfung, Hardware-Token oder Cloud-HSM | seit 2024 **kein** Sofort-Vertrauen mehr, Reputation baut sich wie bei OV auf |
| Azure Trusted Signing (Microsoft) | ca. 10 USD pro Monat (Basic, 5.000 Signaturen), also rund 120 USD pro Jahr | Azure-Konto; Organisationen mit mindestens 3 Jahren nachweisbarer Geschäftstätigkeit, Einzelpersonen nur in ausgewählten Ländern (Stand prüfen); Zertifikate leben nur 3 Tage, Schlüssel bleibt bei Microsoft | wie OV, Reputation hängt an der geprüften Identität, nicht am einzelnen Zertifikat, und überlebt deshalb Zertifikatswechsel |

Hardware-Pflicht seit 2023: Ein privater Schlüssel als `.pfx` in einem GitHub-Secret ist nicht mehr erlaubt.
Für CI kommen deshalb praktisch nur Cloud-Signieren der CA oder Azure Trusted Signing in Frage, ein
USB-Token funktioniert auf GitHub-Runnern nicht.

Aufwand in `release.yml`:
- Signiert werden müssen `PrivChain.exe` (vor dem Einpacken) und der fertige Installer, jeweils mit Zeitstempel
  (RFC 3161). Die Ed25519-Update-Signatur muss **danach** entstehen, weil sie den SHA-256 der fertigen Datei deckt.
- Der Build-Job hat bewusst keine Secrets. Saubere Lösung: ein zusätzlicher Windows-Job zwischen `build` und
  `sign-and-publish`, der nur das Artefakt lädt, signiert und wieder hochlädt. Bei Azure Trusted Signing reicht
  dafür OIDC (`id-token: write`, föderierte Anmeldung ohne dauerhaftes Secret) plus die offizielle Action,
  per Commit-SHA gepinnt. Die `.exe` im Installer muss vorher signiert sein, also entweder Inno Setup
  ebenfalls in diesem Job ausführen oder `SignTool=` in `installer.iss` nutzen.
- Geschätzt ein bis zwei Tage Arbeit plus Identitätsprüfung durch CA oder Microsoft (Tage bis Wochen).

Empfehlung: Wenn signiert werden soll, Azure Trusted Signing (günstigster Weg, CI-tauglich ohne Hardware),
sofern die Identitätsprüfung für dich möglich ist. Sonst OV mit Cloud-Signieren der CA. EV lohnt sich wegen
des weggefallenen SmartScreen-Vorteils nicht mehr. Entscheidung offen (U10).
