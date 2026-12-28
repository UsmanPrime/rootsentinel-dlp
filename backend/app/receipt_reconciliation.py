"""Verify connector observations against an independently witnessed release start."""

import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .checkpoint_trust import EpochKey, _key_map, _verify_ack
from .crypto.transparency import event_leaf, leaf_hash, verify_inclusion
from .errors import DomainError


_SHA = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"connector_id", "delivery_id", "transfer_id", "file_sha256", "size"}


def observation_bytes(receipt: dict) -> bytes:
    if set(receipt) != _FIELDS or any(type(receipt[field]) is not str or str(UUID(receipt[field])) != receipt[field]
                                      for field in ("connector_id", "delivery_id", "transfer_id")):
        raise ValueError("Invalid connector observation identity")
    if not _SHA.fullmatch(receipt["file_sha256"]) or type(receipt["size"]) is not int or not 0 <= receipt["size"] <= 2097152:
        raise ValueError("Invalid connector observation commitment")
    return b"RootSentinelConnectorObservation\x00\x01" + json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                                                                       ensure_ascii=True).encode("ascii")


class ReceiptReconciler:
    def __init__(self, connector_keys: dict[str, bytes], witness_keys: tuple[EpochKey, ...]):
        self.connectors = {connector: Ed25519PublicKey.from_public_bytes(public) for connector, public in connector_keys.items()}
        self.witnesses = _key_map(witness_keys)

    def _signed(self, receipt, signature):
        try:
            self.connectors[receipt["connector_id"]].verify(signature, observation_bytes(receipt))
        except (ValueError, KeyError, TypeError, InvalidSignature):
            raise DomainError("CONNECTOR_OBSERVATION_INVALID", 422) from None

    def verify_pickup(self, receipt: dict, signature: bytes, *, checkpoint: dict, event: str, sequence: int,
                      path: list[bytes]) -> None:
        """The same check for a tenant release, whose log leaf is the canonical event itself."""
        _verify_ack(checkpoint, self.witnesses)
        self._signed(receipt, signature)
        started = json.loads(event)
        expected = dict(kind="TENANT_RELEASE_STARTED", tenant_id=checkpoint["log_id"], operation="WINDOWS_PICKUP",
                        connector_id=receipt["connector_id"], job_id=receipt["transfer_id"],
                        sha256=receipt["file_sha256"], size=receipt["size"])
        if (receipt["delivery_id"] != receipt["transfer_id"] or any(started.get(key) != value for key, value in expected.items())
                or not verify_inclusion(leaf_hash(event.encode("ascii")), sequence - 1, checkpoint["tree_size"], path,
                                        bytes.fromhex(checkpoint["root_hash"]))):
            raise DomainError("CONNECTOR_OBSERVATION_UNRECONCILED", 409)

    def verify_observation(self, receipt: dict, signature: bytes, *, checkpoint: dict,
                           canonical: str, mac: str, path: list[bytes]) -> None:
        """A success corroborates this observation only; it does not prove completeness of either event stream."""
        _verify_ack(checkpoint, self.witnesses)
        self._signed(receipt, signature)
        try:
            if len(canonical) > 16384 or not _SHA.fullmatch(mac) or len(path) > 32 \
                    or any(type(node) is not bytes or len(node) != 32 for node in path):
                raise ValueError("Invalid receipt proof size")
            event = json.loads(canonical)
            if event["kind"] != "RELEASE_STARTED" or event["stream_id"] != checkpoint["log_id"]:
                raise ValueError("Unexpected audit event")
            details = event["details"]
            if (event["resource_id"], details["digest"], details["size"]) != (
                    receipt["transfer_id"], receipt["file_sha256"], receipt["size"]):
                raise ValueError("Observation and release differ")
            if not verify_inclusion(leaf_hash(event_leaf(canonical, mac)), event["sequence"] - 1,
                                    checkpoint["tree_size"], path, bytes.fromhex(checkpoint["root_hash"])):
                raise ValueError("Observation proof invalid")
        except (ValueError, KeyError, TypeError):
            raise DomainError("CONNECTOR_OBSERVATION_UNRECONCILED", 409) from None
