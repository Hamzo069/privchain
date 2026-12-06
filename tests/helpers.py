import tempfile
from pathlib import Path

from privchain.chain import Blockchain
from privchain.crypto import SigningKey
from privchain.storage import SQLiteStorage

FAST_KDF = {"t": 1, "m": 64, "p": 1}  # tests only – real wallets use crypto.DEFAULT_KDF


class ChainFixture:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        # cleanups, not tearDown: they run after the tests' own addCleanup(close) calls (Windows file locks)
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.authority = SigningKey()
        self.store = SQLiteStorage(self.dir / "chain.db")
        self.addCleanup(lambda: self.store.close())  # self.store may be replaced by a test
        self.chain = Blockchain.initialize(self.store, self.authority)
