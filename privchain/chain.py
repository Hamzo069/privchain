"""Blockchain engine: genesis, mempool, block production, validation."""
import time

from . import block as blk
from . import tx as txm
from .consensus import ENGINES, Consensus, ConsensusError, ProofOfAuthority
from .crypto import SigningKey
from .ledger import Ledger, LedgerError
from .serialize import canonical
from .storage import MEMPOOL_TTL, SQLiteStorage

MAX_FUTURE_DRIFT = 120  # seconds a block timestamp may lie in the future


class ValidationError(ValueError):
    pass


def make_genesis(authority: SigningKey, timestamp: int | None = None) -> dict:
    header = {"version": blk.BLOCK_VERSION, "height": 0,
              "timestamp": int(time.time()) if timestamp is None else timestamp,
              "prev_hash": blk.ZERO_HASH, "merkle_root": blk.merkle_root([]), "tx_count": 0,
              "consensus": None,
              "extra": {"chain": "privchain", "consensus": "poa", "authorities": [authority.public_hex]}}
    poa = ProofOfAuthority([authority.public_hex], authority)
    return _seal(header, [], poa)


def _seal(header: dict, txs: list, consensus: Consensus) -> dict:
    header["consensus"] = consensus.describe()
    h = blk.header_hash(header)
    header["consensus"]["signature"] = consensus.sign(h)
    return {"header": header, "hash": h, "txs": txs}


def consensus_from_genesis(genesis: dict, key: SigningKey | None = None) -> Consensus:
    extra = genesis["header"]["extra"]
    engine = ENGINES.get(extra.get("consensus"))
    if engine is None:
        raise ValidationError(f"unknown consensus engine {extra.get('consensus')!r}")
    return engine(extra["authorities"], key)


def validate_block(b: dict, prev: dict | None, consensus: Consensus, now: int | None = None,
                   seen_tx_ids: set | None = None, ledger: Ledger | None = None) -> None:
    """ledger: token state before this block; it is advanced in place when the block is valid."""
    """Full validation of one block against its predecessor. Raises ValidationError."""
    if not isinstance(b, dict) or set(b) != {"header", "hash", "txs"}:
        raise ValidationError("block has missing or unexpected fields")
    h, txs = b["header"], b["txs"]
    if not isinstance(h, dict) or set(h) != blk.HEADER_FIELDS:
        raise ValidationError("header has missing or unexpected fields")
    if h["version"] != blk.BLOCK_VERSION:
        raise ValidationError(f"unsupported block version {h['version']!r}")
    if not isinstance(h["extra"], dict):
        raise ValidationError("extra must be an object")
    if not isinstance(txs, list) or len(txs) > blk.MAX_TXS_PER_BLOCK or h["tx_count"] != len(txs):
        raise ValidationError("tx_count does not match transactions")
    try:
        size = len(canonical(b))
    except (ValueError, RecursionError) as e:  # floats, odd types, absurd nesting
        raise ValidationError(f"block is not valid chain data ({type(e).__name__})") from None
    if size > blk.MAX_BLOCK_BYTES:
        raise ValidationError(f"block larger than {blk.MAX_BLOCK_BYTES} bytes")
    if not isinstance(h["timestamp"], int) or isinstance(h["timestamp"], bool):
        raise ValidationError("invalid timestamp")
    if prev is None:
        if h["height"] != 0 or h["prev_hash"] != blk.ZERO_HASH:
            raise ValidationError("invalid genesis linkage")
    else:
        if h["height"] != prev["header"]["height"] + 1:
            raise ValidationError(f"height {h['height']} does not follow {prev['header']['height']}")
        if h["prev_hash"] != prev["hash"]:
            raise ValidationError(f"block {h['height']}: prev_hash does not match previous block hash")
        if h["timestamp"] < prev["header"]["timestamp"]:
            raise ValidationError(f"block {h['height']}: timestamp earlier than previous block")
    if h["timestamp"] > (int(time.time()) if now is None else now) + MAX_FUTURE_DRIFT:
        raise ValidationError(f"block {h['height']}: timestamp too far in the future")

    ids = set()
    for t in txs:
        try:
            txm.validate(t)
        except txm.TxError as e:
            raise ValidationError(f"block {h['height']}: invalid transaction: {e}") from None
        if t["id"] in ids or (seen_tx_ids is not None and t["id"] in seen_tx_ids):
            raise ValidationError(f"block {h['height']}: duplicate transaction {t['id']}")
        ids.add(t["id"])
    if h["merkle_root"] != blk.merkle_root([t["id"] for t in txs]):
        raise ValidationError(f"block {h['height']}: merkle root does not match transactions")
    computed = blk.header_hash(h)
    if b["hash"] != computed:
        raise ValidationError(f"block {h['height']}: stored hash does not match header (tampered)")
    try:
        consensus.verify(h, computed)
    except ConsensusError as e:
        raise ValidationError(f"block {h['height']}: {e}") from None
    if ledger is not None:
        trial = ledger.copy()
        for t in txs:
            try:
                trial.apply(t)
            except LedgerError as e:
                raise ValidationError(f"block {h['height']}: {e}") from None
        ledger.__dict__.update(trial.__dict__)  # adopt the new state only if the whole block is valid
    if seen_tx_ids is not None:
        seen_tx_ids |= ids


class Blockchain:
    def __init__(self, store: SQLiteStorage):
        self.store = store

    @classmethod
    def initialize(cls, store: SQLiteStorage, authority: SigningKey) -> "Blockchain":
        if store.height() >= 0:
            raise ValidationError("chain already initialized")
        g = make_genesis(authority)
        validate_block(g, None, consensus_from_genesis(g))
        store.append_block(g)
        return cls(store)

    @classmethod
    def from_genesis(cls, store: SQLiteStorage, genesis: dict) -> "Blockchain":
        """Start a replica of someone else's chain (joining a network)."""
        if store.height() >= 0:
            raise ValidationError("chain already initialized")
        validate_block(genesis, None, consensus_from_genesis(genesis))
        store.append_block(genesis)
        return cls(store)

    def accept_block(self, b: dict) -> None:
        """Append a block received from a peer – after exactly the same full validation as everywhere else."""
        prev = self.store.get_block(self.store.height())
        validate_block(b, prev, consensus_from_genesis(self.genesis), seen_tx_ids=self.store.tx_ids(),
                       ledger=Ledger.from_store(self.store))
        self.store.append_block(b)

    @property
    def genesis(self) -> dict:
        g = self.store.get_block(0)
        if g is None:
            raise ValidationError("chain not initialized")
        return g

    def submit(self, t: dict) -> str:
        try:
            txm.validate(t)
        except txm.TxError as e:
            raise ValidationError(f"invalid transaction: {e}") from None
        if self.store.has_tx(t["id"]):
            raise ValidationError("transaction already known")
        if t["timestamp"] < time.time() - MEMPOOL_TTL:
            raise ValidationError("transaction expired (older than 24 hours)")
        try:  # token rules against confirmed + pending state
            Ledger.from_store(self.store, include_mempool=True).apply(t)
        except LedgerError as e:
            raise ValidationError(str(e)) from None
        self.store.mempool_add(t)
        return t["id"]

    def produce_block(self, authority: SigningKey) -> dict:
        consensus = consensus_from_genesis(self.genesis, authority)
        prev = self.store.get_block(self.store.height())
        txs, ledger, size = [], Ledger.from_store(self.store), 4096  # 4096: header + framing reserve
        for t in self.store.mempool(blk.MAX_TXS_PER_BLOCK):
            try:
                txm.validate(t)
                size += len(canonical(t)) + 1
                if size > blk.MAX_BLOCK_BYTES:
                    break  # the rest waits for the next block
                ledger.apply(t)
                txs.append(t)
            except (txm.TxError, LedgerError):
                self.store.mempool_remove(t["id"])  # tampered or no longer valid (e.g. double spend): drop it
        header = {"version": blk.BLOCK_VERSION, "height": prev["header"]["height"] + 1,
                  "timestamp": max(int(time.time()), prev["header"]["timestamp"]),
                  "prev_hash": prev["hash"], "merkle_root": blk.merkle_root([t["id"] for t in txs]),
                  "tx_count": len(txs), "consensus": None, "extra": {}}
        b = _seal(header, txs, consensus)
        validate_block(b, prev, consensus, ledger=Ledger.from_store(self.store))
        self.store.append_block(b)
        return b

    def validate_chain(self, expected_genesis: str | None = None) -> dict:
        """Re-verify every block from raw stored data. Never raises; returns a report.

        expected_genesis: genesis hash pinned outside the database (node.json). Without it,
        someone with write access to the DB could replace the whole chain incl. genesis.
        """
        errors, prev, consensus, seen, count, ledger = [], None, None, set(), 0, Ledger()
        try:
            for height, stored_hash, b in self.store.iter_blocks():
                count += 1
                if consensus is None:
                    if expected_genesis and b.get("hash") != expected_genesis:
                        raise ValidationError("genesis block differs from the pinned genesis hash (chain replaced)")
                    consensus = consensus_from_genesis(b)
                if height != b["header"]["height"] or stored_hash != b["hash"]:
                    raise ValidationError(f"block {height}: database index does not match block data")
                validate_block(b, prev, consensus, seen_tx_ids=seen, ledger=ledger)
                prev = b
            if count == 0:
                errors.append("chain is empty (not initialized)")
            if self.store.tx_count() != len(seen):
                errors.append("transaction index does not match block contents")
        except (ValidationError, KeyError, TypeError, ValueError) as e:
            errors.append(str(e))
        return {"ok": not errors, "blocks_checked": count, "errors": errors}
