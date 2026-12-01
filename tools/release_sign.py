"""CI helper. Reads the private key from $UPDATE_SIGNING_KEY.

  python tools/release_sign.py pin            -> write the public key into privchain/updater.py
  python tools/release_sign.py sign VER FILE  -> write FILE.sig
"""
import os
import re
import sys
from pathlib import Path

import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))  # run from anywhere, no install needed
from privchain import updater
from privchain.crypto import SigningKey

raw = os.environ.get("UPDATE_SIGNING_KEY", "").strip()
if len(raw) != 64:
    sys.exit("UPDATE_SIGNING_KEY secret missing or malformed")
key = SigningKey(bytes.fromhex(raw))

if sys.argv[1] == "pin":
    p = Path(updater.__file__)
    src, n = re.subn(r'^UPDATE_PUBKEY = ".*"$', f'UPDATE_PUBKEY = "{key.public_hex}"', p.read_text(), flags=re.M)
    if n != 1:
        sys.exit("UPDATE_PUBKEY line not found")
    p.write_text(src)
    print("pinned", key.public_hex)
elif sys.argv[1] == "sign":
    version, file = sys.argv[2], Path(sys.argv[3])
    sig = updater.sign_release(key, version, file.read_bytes())
    assert updater.verify_release(version, file.read_bytes(), sig, key.public_hex)
    Path(str(file) + ".sig").write_text(sig)
    print("signed", file.name)
