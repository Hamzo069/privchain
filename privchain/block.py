"""Blocks and Merkle trees.

Block = {"header": {...}, "hash": hex, "txs": [tx, ...]}
header fields: version, height, timestamp, prev_hash, merkle_root, tx_count, consensus, extra

  hash = SHA-256( "privchain/block/v1" || canonical(header with consensus.signature removed) )

The consensus engine then signs `hash`. Changing any header field, any transaction
(-> merkle_root) or the previous block (-> prev_hash) changes the hash.
`extra` is a free object reserved for future, versioned extensions (also hashed).
"""
import copy

from . import crypto
from .serialize import canonical

BLOCK_VERSION = 1
DOMAIN = b"privchain/block/v1"
HEADER_FIELDS = {"version", "height", "timestamp", "prev_hash", "merkle_root", "tx_count", "consensus", "extra"}
ZERO_HASH = "00" * 32
MAX_TXS_PER_BLOCK = 1000
MAX_BLOCK_BYTES = 4 * 1024 * 1024  # canonical size; keeps every block below the P2P response limit


def merkle_root(tx_ids: list[str]) -> str:
    """Merkle root with leaf/node domain separation (0x00/0x01).

    An odd node is promoted unchanged instead of being duplicated, which avoids
    Bitcoin's duplicate-leaf ambiguity (CVE-2012-2459).
    """
    if not tx_ids:
        return crypto.sha256(b"\x00").hex()
    level = [crypto.sha256(b"\x00" + bytes.fromhex(i)) for i in tx_ids]
    while len(level) > 1:
        nxt = [crypto.sha256(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def unsigned_header(header: dict) -> dict:
    h = copy.deepcopy(header)
    if isinstance(h.get("consensus"), dict):
        h["consensus"].pop("signature", None)
    return h


def header_hash(header: dict) -> str:
    return crypto.sha256(DOMAIN + canonical(unsigned_header(header))).hex()
