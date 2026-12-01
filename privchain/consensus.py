"""Consensus engines. The chain only talks to the `Consensus` interface.

v1 ships Proof of Authority (PoA) with a fixed authority set taken from the genesis block.
For a single local node this means: the node key signs every block; nobody without that key
can produce a block that validates. It does NOT provide Byzantine fault tolerance, liveness
with multiple producers, or protection if the authority key is stolen (see docs/SECURITY.md).

Future engines (multi-authority PoA rotation, PoS, BFT) implement the same three methods
and register under a new `type` name.
"""
from abc import ABC, abstractmethod

from . import crypto


class ConsensusError(ValueError):
    pass


class Consensus(ABC):
    name: str

    @abstractmethod
    def describe(self) -> dict:
        """Consensus fields put into a new header before hashing (without signature)."""

    @abstractmethod
    def sign(self, block_hash: str) -> str:
        """Seal a block hash. Only callable on a node that may produce blocks."""

    @abstractmethod
    def verify(self, header: dict, block_hash: str) -> None:
        """Raise ConsensusError if the header's consensus data is invalid."""


class ProofOfAuthority(Consensus):
    name = "poa"

    def __init__(self, authorities: list[str], key: crypto.SigningKey | None = None):
        self.authorities = set(authorities)
        self.key = key
        if key is not None and key.public_hex not in self.authorities:
            raise ConsensusError("this key is not an authority of this chain")

    def describe(self) -> dict:
        if self.key is None:
            raise ConsensusError("no authority key loaded")
        return {"type": self.name, "authority": self.key.public_hex}

    def sign(self, block_hash: str) -> str:
        if self.key is None:
            raise ConsensusError("no authority key loaded")
        return self.key.sign(bytes.fromhex(block_hash))

    def verify(self, header: dict, block_hash: str) -> None:
        c = header.get("consensus")
        if not isinstance(c, dict) or set(c) != {"type", "authority", "signature"} or c["type"] != self.name:
            raise ConsensusError("malformed consensus data")
        if c["authority"] not in self.authorities:
            raise ConsensusError("block signed by a non-authority key")
        if not crypto.verify(c["authority"], c["signature"], bytes.fromhex(block_hash)):
            raise ConsensusError("invalid authority signature")


ENGINES = {ProofOfAuthority.name: ProofOfAuthority}
