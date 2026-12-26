"""External signing and independently durable acknowledgements for committed audit heads."""

from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from time import monotonic
from types import MappingProxyType
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .crypto.transparency import key_id_for, sth_bytes, verify_consistency, verify_head, verify_inclusion
from .errors import DomainError
from .private_files import private_directory, regular, sync_directory


PROVIDER_VERSION = "rs-ed25519-provider-v1"
ACK_FORMAT = "rs-witness-ack-v1"
MAX_TREE_SIZE = 2**31 - 1  # the sequence column; proofs for this size still fit in 32 nodes
ACK_ATTEMPTS = 4
ACK_BUDGET = 15.0


class SigningProvider(Protocol):
    provider_version: str
    active_id: str
    public: Mapping[str, bytes]

    @property
    def available(self) -> bool: ...
    def require(self): ...
    def public_key(self, key_id: str) -> bytes: ...
    def sign(self, fields: dict) -> bytes: ...


@dataclass(frozen=True)
class EpochKey:
    epoch: int
    public_key: bytes

    def __post_init__(self):
        key_id_for(self.public_key)
        if type(self.epoch) is not int or self.epoch < 1:
            raise ValueError("Invalid signer epoch")

    @property
    def id(self):
        return key_id_for(self.public_key)


def _key_map(keys):
    keys = tuple(keys)
    by_id = {key.id: key for key in keys}
    if not 1 <= len(keys) <= 32 or len(by_id) != len(keys) or len({key.epoch for key in keys}) != len(keys):
        raise ValueError("Signer history must have unique keys and epochs")
    return MappingProxyType(by_id)


class ExternalSigningProvider:
    """The authenticated transport must impose a deadline and never return private material."""

    provider_version = PROVIDER_VERSION

    def __init__(self, active: EpochKey, history: tuple[EpochKey, ...], transport: Callable[[str, int, bytes], bytes]):
        self.active = active
        self.keys = _key_map((*history, active))
        if any(key.epoch >= active.epoch for key in history):
            raise ValueError("Historical epochs must precede the active epoch")
        self.public = MappingProxyType({key.id: key.public_key for key in self.keys.values()})
        self.active_id = active.id
        self.transport = transport

    @property
    def available(self):
        return True

    def require(self):
        return self.public_key(self.active_id)

    def public_key(self, key_id):
        try:
            return self.public[key_id]
        except KeyError:
            raise DomainError("TRANSPARENCY_KEY_UNAVAILABLE", 503) from None

    def sign(self, fields):
        try:
            signature = self.transport(self.active_id, self.active.epoch, sth_bytes(fields))
            if type(signature) is not bytes or not verify_head(self.active.public_key, fields, signature):
                raise ValueError("Invalid signature")
            return signature
        except Exception:
            raise DomainError("TRANSPARENCY_SIGNING_FAILED", 503) from None


def _head_parts(head):
    fields = {key: value for key, value in head.items() if key != "signature"}
    signature = bytes.fromhex(head["signature"])
    root = bytes.fromhex(fields["root_hash"])
    if len(signature) != 64 or len(root) != 32 or not 0 < fields["tree_size"] <= MAX_TREE_SIZE:
        raise ValueError("Invalid checkpoint")
    return fields, signature, root


def _head_digest(head):
    fields, signature, _ = _head_parts(head)
    return sha256(sth_bytes(fields) + signature).hexdigest()


def _ack_bytes(ack):
    names = {"format", "log_id", "tree_size", "root_hash", "head_digest", "key_id", "epoch"}
    blank = {key: value for key, value in ack.items() if key != "signature"}
    if set(blank) != names or blank["format"] != ACK_FORMAT or type(blank["epoch"]) is not int \
            or type(blank["tree_size"]) is not int or not 0 < blank["tree_size"] <= MAX_TREE_SIZE:
        raise ValueError("Invalid acknowledgement")
    if any(type(blank[key]) is not str for key in names - {"epoch", "tree_size"}) or any(
            len(blank[name]) != 64 or len(bytes.fromhex(blank[name])) != 32
            for name in ("root_hash", "head_digest", "key_id")):
        raise ValueError("Invalid acknowledgement")
    return b"RootSentinelWitness\x00\x01" + json.dumps(blank, sort_keys=True, separators=(",", ":"),
                                                       ensure_ascii=True).encode("ascii")


def _verify_ack(value, keys):
    try:
        key = keys[value["key_id"]]
        if value["epoch"] != key.epoch:
            raise ValueError("Unexpected witness epoch")
        Ed25519PublicKey.from_public_bytes(key.public_key).verify(bytes.fromhex(value["signature"]), _ack_bytes(value))
    except (KeyError, TypeError, ValueError, InvalidSignature):
        raise DomainError("WITNESS_ACK_INVALID", 503) from None


class WitnessClient(Protocol):
    def latest(self, log_id: str) -> dict: ...
    def accept(self, head: dict, proof: list[bytes]) -> dict: ...


class CheckpointWitness:
    """Run under a separate operator with a private, durable volume. Startup never recreates lost state."""

    def __init__(self, path: Path, log_id: str, gateway_keys: Mapping[str, bytes], witness_keys: tuple[EpochKey, ...],
                 active: EpochKey, sign: Callable[[bytes], bytes]):
        private_directory(path.parent)
        self.path, self.log_id = path, log_id
        self.gateway_keys = MappingProxyType(dict(gateway_keys))
        self.keys, self.active, self.sign = _key_map((*witness_keys, active)), active, sign
        if any(key.epoch >= active.epoch for key in witness_keys):
            raise ValueError("Historical witness epochs must precede the active epoch")

    def _connect(self):
        if not regular(self.path.lstat()):
            raise DomainError("WITNESS_UNAVAILABLE", 503)
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=3)
        try:
            db.execute("PRAGMA synchronous=FULL")
        except BaseException:
            db.close()
            raise
        return db

    def _checked_head(self, head):
        try:
            fields, signature, root = _head_parts(head)
            if fields["log_id"] != self.log_id or not verify_head(self.gateway_keys[fields["key_id"]], fields, signature):
                raise ValueError("Untrusted head")
            return root
        except (TypeError, KeyError, ValueError):
            raise DomainError("WITNESS_HEAD_INVALID", 503) from None

    def _ack(self, head):
        ack = dict(format=ACK_FORMAT, log_id=self.log_id, tree_size=head["tree_size"], root_hash=head["root_hash"],
                   head_digest=_head_digest(head), key_id=self.active.id, epoch=self.active.epoch)
        ack["signature"] = self.sign(_ack_bytes(ack)).hex()
        _verify_ack(ack, self.keys)
        return ack

    def initialize(self, trusted_anchor):
        """Explicit one-time enrollment on a separately trusted, already committed gateway head."""
        self._checked_head(trusted_anchor)
        ack = self._ack(trusted_anchor)
        os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        with closing(self._connect()) as db, db:
            db.execute("CREATE TABLE checkpoint (id INTEGER PRIMARY KEY CHECK(id = 1), ack TEXT NOT NULL)")
            db.execute("INSERT INTO checkpoint VALUES (1, ?)", (json.dumps(ack),))
        sync_directory(self.path.parent)

    def _latest(self, db):
        row = db.execute("SELECT ack FROM checkpoint WHERE id = 1").fetchone()
        if row is None:
            raise DomainError("WITNESS_UNAVAILABLE", 503)
        ack = json.loads(row[0])
        _verify_ack(ack, self.keys)
        if ack["log_id"] != self.log_id:
            raise DomainError("WITNESS_ACK_INVALID", 503)
        return ack

    def latest(self, log_id):
        if log_id != self.log_id:
            raise DomainError("WITNESS_HEAD_INVALID", 503)
        with closing(self._connect()) as db:
            return self._latest(db)

    def accept(self, head, proof):
        root = self._checked_head(head)
        if len(proof) > 32 or any(type(node) is not bytes or len(node) != 32 for node in proof):
            raise DomainError("WITNESS_PROOF_INVALID", 503)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            previous = self._latest(db)
            if head["tree_size"] < previous["tree_size"]:
                raise DomainError("WITNESS_ROLLBACK", 503)
            if head["tree_size"] == previous["tree_size"]:
                if proof or _head_digest(head) != previous["head_digest"]:
                    raise DomainError("WITNESS_CONFLICT", 503)
                return previous
            if not verify_consistency(previous["tree_size"], head["tree_size"], bytes.fromhex(previous["root_hash"]), root, proof):
                raise DomainError("WITNESS_PROOF_INVALID", 503)
            ack = self._ack(head)
            db.execute("UPDATE checkpoint SET ack = ? WHERE id = 1", (json.dumps(ack),))
        return ack


class ReleaseTrust:
    def __init__(self, client: WitnessClient, keys: tuple[EpochKey, ...]):
        self.client, self.keys = client, _key_map(keys)

    def status(self, log_id):
        try:
            ack = self.client.latest(log_id)
            _verify_ack(ack, self.keys)
            if ack["log_id"] != log_id:
                raise DomainError("WITNESS_ACK_INVALID", 503)
            return ack
        except DomainError:
            raise
        except Exception:
            raise DomainError("WITNESS_UNAVAILABLE", 503) from None

    def require_ack(self, committed_head: dict, consistency: Callable[[int, int], list[bytes]], *,
                    leaf: bytes | None = None, covering: Callable[[int], tuple | None] | None = None,
                    public_key: Callable[[str], bytes] | None = None):
        """Return only when the witness durably covers this committed head.

        A concurrent release can move the witness first. A refused submission is then resolved from the signed
        witness state: it is repeated from a newer smaller head, or accepted when the witness already holds this
        head or a later one. ``covering(size)`` returns the committed later head, the consistency proof from this
        head and the inclusion proof of ``leaf``, the last leaf under this head. Without progress the refusal stands.
        """
        try:
            size, deadline = committed_head["tree_size"], monotonic() + ACK_BUDGET
            refusal, seen = None, 0
            for _ in range(ACK_ATTEMPTS):
                prior = self.status(committed_head["log_id"])
                if refusal is not None and prior["tree_size"] <= seen:
                    raise refusal
                if prior["tree_size"] > size:
                    self._require_covered(committed_head, prior, leaf, covering, public_key)
                    return
                if refusal is not None and prior["tree_size"] == size:
                    self._require_same(committed_head, prior, "WITNESS_CONFLICT")
                    return
                proof = consistency(prior["tree_size"], size)
                try:
                    ack = self.client.accept(committed_head, proof)
                except Exception as error:
                    refusal = error if isinstance(error, DomainError) else DomainError("WITNESS_UNAVAILABLE", 503)
                    seen = prior["tree_size"]
                    if monotonic() >= deadline:
                        break
                    continue
                _verify_ack(ack, self.keys)
                self._require_same(committed_head, ack, "WITNESS_ACK_INVALID")
                return
            raise refusal
        except DomainError:
            raise
        except Exception:
            raise DomainError("WITNESS_UNAVAILABLE", 503) from None

    @staticmethod
    def _require_same(head, ack, code):
        if (ack["log_id"], ack["tree_size"], ack["head_digest"], ack["root_hash"]) != (
                head["log_id"], head["tree_size"], _head_digest(head), head["root_hash"]):
            raise DomainError(code, 503)

    def _require_covered(self, head, ack, leaf, covering, public_key):
        """The witnessed later head must be ours, extend this head and contain this exact event."""
        if leaf is None or covering is None or public_key is None:
            raise DomainError("WITNESS_CONFLICT", 503)
        evidence = covering(ack["tree_size"])
        if evidence is None:
            raise DomainError("WITNESS_CONFLICT", 503)
        later, consistency, inclusion = evidence
        self._require_same(later, ack, "WITNESS_CONFLICT")
        fields, signature, root = _head_parts(later)
        size = head["tree_size"]
        if (later["log_id"] != head["log_id"] or not verify_head(public_key(fields["key_id"]), fields, signature)
                or not verify_consistency(size, fields["tree_size"], bytes.fromhex(head["root_hash"]), root, consistency)
                or not verify_inclusion(leaf, size - 1, fields["tree_size"], inclusion, root)):
            raise DomainError("WITNESS_CONFLICT", 503)
