# Supply chain (build and release)

## What is pinned

| Component | Where | Check |
|---|---|---|
| GitHub Actions | `ci.yml`, `release.yml` | every `uses:` line pinned to a 40-character commit SHA |
| Python packages, tests | `packaging/ci-requirements.txt` | `pip install --require-hashes --no-deps`, then the project with `--no-build-isolation` |
| Python packages, build | `packaging/build-requirements.txt` | same, Windows wheels |
| Python packages, signing | `packaging/sign-requirements.txt` | same, binary wheels only |
| Tor Expert Bundle | `release.yml` `TOR_VERSION` + `TOR_SHA256` | `sha256sum -c` **and** PGP signature from the Tor Browser developer key `EF6E 286D DA85 EA2A 4BA7 DE68 4E2C 6E87 9329 8290` |
| Inno Setup | `release.yml` `INNO_VERSION` + `INNO_SHA256` | SHA-256 of the official installer; afterwards `ISCC.exe` must report exactly the pinned version. A copy preinstalled on the runner is never used. |

If a pin is still `UNPINNED` or a hash does not match, the build stops. There is no fallback to "latest version" or
to an unchecked download.

## Bumping pins

Always on your own computer, never from the workflow. Check hash and signature yourself, then commit.

**Tor Expert Bundle**
1. Choose the version: the current stable Tor Browser version at <https://dist.torproject.org/torbrowser/>.
2. Download `tor-expert-bundle-windows-x86_64-<ver>.tar.gz` and `.asc` from `https://dist.torproject.org/torbrowser/<ver>/`.
3. Check the signature:
   `gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org` and
   `gpg --verify <file>.asc <file>`. The fingerprint must be `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`.
4. Run `sha256sum <file>` and compare with `sha256sums-signed-build.txt` in the same directory.
5. Set `TOR_VERSION` and `TOR_SHA256` in `release.yml`.

Old versions disappear from `dist.torproject.org`. The workflow then downloads from
`https://archive.torproject.org/tor-package-archive/torbrowser/<ver>/` (same file, same hash, same signature).
Still check on every release whether a newer Tor version with security fixes exists.

**Inno Setup**
1. Choose the version at <https://jrsoftware.org/isdl.php>.
2. Download `https://github.com/jrsoftware/issrc/releases/download/is-<ver with _>/innosetup-<ver>.exe` (official
   releases by the Inno Setup author) and compute `sha256sum`. The file is Authenticode-signed by Jordan Russell:
   check it on Windows with `Get-AuthenticodeSignature`.
3. Set `INNO_VERSION` (three parts, e.g. `6.4.3`) and `INNO_SHA256`.

**Python packages:** the command is at the top of each requirements file (`uv pip compile … --generate-hashes`).
Keep the same versions in `build-`, `ci-` and `sign-requirements.txt`.

## Authenticode (analysis only, nothing implemented)

Today only the update is signed, with Ed25519 (`tools/release_sign.py`, key only in the `sign-and-publish` job).
The installer itself has no Authenticode signature. As a result, Windows SmartScreen shows "Windows protected your PC"
(unknown publisher) on first start until the file has enough reputation. Authenticity can only be checked via the
SHA-256 on the release page.

| Option | Cost per year (rough, check before buying) | Requirements | SmartScreen |
|---|---|---|---|
| OV certificate (Organization Validation) | approx. €200–500 | verified company or individual (depending on the CA); since June 2023 keys only on hardware (token/HSM) or the CA's cloud HSM, cloud signing often extra (approx. €10–30 per month) | reputation builds up through downloads, warning continues at first |
| EV certificate (Extended Validation) | approx. €300–700 | registered company, stricter checks, hardware token or cloud HSM | since 2024 **no** instant trust any more, reputation builds up as with OV |
| Azure Trusted Signing (Microsoft) | approx. USD 10 per month (Basic, 5,000 signatures), so about USD 120 per year | Azure account; organizations with at least 3 years of verifiable business history, individuals only in selected countries (check current status); certificates live only 3 days, the key stays with Microsoft | like OV; reputation is tied to the verified identity, not the individual certificate, and therefore survives certificate changes |

Hardware requirement since 2023: a private key as a `.pfx` in a GitHub secret is no longer allowed. For CI that
practically leaves the CA's cloud signing or Azure Trusted Signing; a USB token does not work on GitHub runners.

Work needed in `release.yml`:
- `PrivChain.exe` (before packaging) and the finished installer must both be signed, each with a timestamp
  (RFC 3161). The Ed25519 update signature must be created **afterwards**, because it covers the SHA-256 of the
  finished file.
- The build job deliberately has no secrets. Clean solution: an extra Windows job between `build` and
  `sign-and-publish` that only downloads the artifact, signs it and uploads it again. With Azure Trusted Signing,
  OIDC (`id-token: write`, federated sign-in without a permanent secret) plus the official action, pinned by commit
  SHA, is enough. The `.exe` inside the installer must be signed first, so either run Inno Setup in that job too or
  use `SignTool=` in `installer.iss`.
- Estimated one to two days of work plus identity verification by the CA or Microsoft (days to weeks).

Recommendation: if signing is wanted, Azure Trusted Signing (cheapest way, works in CI without hardware), provided
the identity verification is possible for you. Otherwise OV with the CA's cloud signing. EV is no longer worth it
since the SmartScreen advantage is gone. Decision open (U10).
