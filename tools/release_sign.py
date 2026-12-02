"""CI helper. Reads the private key from $UPDATE_SIGNING_KEY.

  python tools/release_sign.py sign VER FILE  -> write FILE.sig (verified against privchain.updater.UPDATE_PUBKEY)
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run from anywhere, no install needed
from privchain import updater
from privchain.crypto import SigningKey

if len(sys.argv) != 4 or sys.argv[1] != "sign":
    sys.exit(__doc__)
raw = os.environ.get("UPDATE_SIGNING_KEY", "").strip()
if len(raw) != 64:
    sys.exit("UPDATE_SIGNING_KEY secret missing or malformed")
key = SigningKey(bytes.fromhex(raw))
if key.public_hex != updater.UPDATE_PUBKEY:
    sys.exit("UPDATE_SIGNING_KEY does not match UPDATE_PUBKEY in privchain/updater.py")

version, file = sys.argv[2], Path(sys.argv[3])
data = file.read_bytes()
sig = updater.sign_release(key, version, data)
# verifies against the committed public key, i.e. exactly what installed apps will check
if not updater.verify_release(version, data, sig):
    sys.exit("signature does not verify against UPDATE_PUBKEY")
Path(str(file) + ".sig").write_text(sig)
print("signed", file.name)
