import tempfile
from pathlib import Path

from privchain.chain import Blockchain
from privchain.crypto import SigningKey
from privchain.storage import SQLiteStorage

FAST_KDF = {"t": 1, "m": 64, "p": 1}  # tests only – real wallets use crypto.DEFAULT_KDF


class ChainFixture:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.authority = SigningKey()
        self.store = SQLiteStorage(self.dir / "chain.db")
        self.chain = Blockchain.initialize(self.store, self.authority)

    def tearDown(self):
        self.store.close()
        self._tmp.cleanup()
