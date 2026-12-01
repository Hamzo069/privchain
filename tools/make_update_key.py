"""Create the release-signing key for automatic updates. Run ONCE on your own PC.

    python tools/make_update_key.py

Prints the private key. Put it into GitHub: repository -> Settings -> Secrets and variables ->
Actions -> New repository secret, name UPDATE_SIGNING_KEY. Also store it in your password manager.
Whoever has this key can publish updates that every installed PrivChain accepts.
If it is lost, installed apps can no longer be updated automatically (reinstall manually).
"""
import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))  # run from anywhere, no install needed
from privchain.crypto import SigningKey

k = SigningKey()
print("UPDATE_SIGNING_KEY (geheim, nur in GitHub-Secret + Passwortmanager):")
print(k.raw().hex())
print("\nÖffentlicher Schlüssel (nicht geheim):")
print(k.public_hex)
