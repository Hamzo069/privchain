# Entry point for the PyInstaller build (PrivChain.exe).
import sys

if "--selftest" in sys.argv:
    # CI check that the frozen build contains every module (incl. OpenTimestamps + its deps).
    from privchain import anchor, app, cli, explorer, report  # noqa: F401
    from privchain.wallet import check_words, new_words
    from opentimestamps.core.op import OpRIPEMD160, OpSHA256

    assert OpSHA256()(b"x") and OpRIPEMD160()(b"x")
    assert check_words(new_words())  # BIP-39 word list is bundled
    raise SystemExit(0)

from privchain.app import main

raise SystemExit(main())
