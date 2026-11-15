"""A deterministic rs-policy-v3 scan response, built from fixed values. Its JSON bytes were captured from the code
before rule set rs-policy-v4 existed (tests/golden/v3_scan_response.json) and must never change."""
from datetime import datetime, timezone

from app.schemas import (Coverage, DecisionView, DetectionView, ManifestView, MatchView, ProfileEvidence, ProfileMatch,
                         ScanView)

ZERO = "0" * 64
ONE = "1" * 64


def v3_scan_view() -> ScanView:
    manifest = ManifestView(spec_version=1, profile_id="rs-fixed-sha256-v1", file_size=2048, chunk_size=1024, chunk_count=2,
                            file_sha256=ZERO, merkle_root=ONE)
    match = MatchView(asset_id="asset-1", version_id="version-1", exact=False, matched_bytes=1024,
                      coverage=Coverage(numerator=1024, denominator=2048), intervals=[(0, 1024)],
                      blocks=[{"length": 1024, "sha256": ONE, "source_indices": [3], "outbound_indices": [0]}])
    cdc = ProfileEvidence(profile_id="rs-cdc-gear-v1", chunk_count=1, matches=[ProfileMatch(
        asset_id="asset-1", version_id="version-1", matched_bytes=2048, matched_chunks=1,
        coverage=Coverage(numerator=2048, denominator=2048), intervals=[(0, 2048)])])
    canary = ProfileEvidence(profile_id="rs-canary-v1", chunk_count=1, matches=[ProfileMatch(
        asset_id="canary-1", version_id="canary-1", matched_bytes=31, matched_chunks=1,
        coverage=Coverage(numerator=31, denominator=2048), intervals=[(100, 131)])])
    fixed = ProfileEvidence(profile_id="rs-fixed-sha256-v1", chunk_count=2, matches=[ProfileMatch(
        asset_id="asset-1", version_id="version-1", matched_bytes=1024, matched_chunks=1,
        coverage=Coverage(numerator=1024, denominator=2048), intervals=[(0, 1024)])])
    detection = DetectionView(manifest=manifest, registry_revision=7, matches=[match], profiles=[fixed, cdc, canary])
    return ScanView(id="scan-1", actor_id="actor-1", filename="candidate.txt", snapshot_id="snapshot-1",
                    created_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc), policy_id="policy-3", detection=detection,
                    decision=DecisionView(outcome="BLOCK", reason="CANARY_TOKEN_MATCHED", qualifying_versions=["version-1"]))
