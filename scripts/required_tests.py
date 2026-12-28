"""Fail a verification gate when a test it requires was skipped, failed or never collected.

Usage: python -B scripts/required_tests.py GATE JUNIT_XML

An entry is FILE::TEST or FILE::TEST[TOKEN]. TOKEN selects the parametrized cases whose identifier contains it.
Every selected case must have run and passed, and at least one case must be selected.
"""
from pathlib import Path
import re
import sys

from defusedxml import ElementTree

_PDF = "test_document_worker.py::test_worker_extracts_a_text_pdf_in_the_optional_worker_environment"
_FILES = "test_document_files.py::test_text_in_a_form_a_note_and_the_metadata_is_read"
_CONTAINERS = (
    "test_document_containers.py::test_content_after_the_end_of_a_pdf_is_held",
    "test_document_containers.py::test_content_between_pdf_objects_is_held",
    "test_document_containers.py::test_bytes_after_the_end_of_a_compressed_pdf_stream_are_held",
)
_PRINTED = (
    "test_printed_pdf.py::test_a_printed_protected_text_is_blocked",
    "test_printed_pdf.py::test_a_printed_protected_text_is_blocked_by_structured_inspection",
    "test_printed_pdf.py::test_an_empty_page_in_a_readable_pdf_is_allowed",
    "test_printed_pdf.py::test_a_page_that_shows_something_else_than_text_is_held",
    "test_hostile_input.py::test_a_hostile_pdf_gets_an_answer_in_time",
)
_JWT = "test_enterprise_identity.py::test_real_jwt_rejects_wrong_issuer_audience_nonce_and_authorized_party"
_NATIVE = (
    "test_cdc_native.py::test_native_cdc_matches_reference_across_sizes_and_partitions",
    "test_cdc_native.py::test_native_cdc_matches_published_boundaries_and_chunk_hashes",
    "test_cdc_native.py::test_native_backend_is_used_by_gateway_scanning[compiled-extension]",
    "test_delivery_disconnect.py::test_a_client_that_leaves_during_delivery_leaves_the_same_record[native]",
)
REQUIRED = {
    "backend": ("test_base_image_imports.py::test_migrations_and_api_start_without_optional_packages", _PDF, _JWT),
    "postgres": (
        "test_database.py::test_postgresql_orm_normalizes_non_utc_session_timestamps[postgresql]",
        "test_enterprise_jobs.py::test_postgres_provisioning_is_idempotent_and_preserves_existing_roles[postgresql]",
        "test_enterprise_jobs.py::test_postgres_runtime_role_cannot_read_other_tenants[postgresql]",
        "test_enterprise_jobs.py::test_postgres_job_fencing_and_atomic_limits_with_non_bypass_role[postgresql]",
        "test_legacy_registry_import.py::test_legacy_import_has_a_pinned_idempotent_plan_on_an_isolated_restore[postgresql]",
        "test_legacy_registry_import.py::test_historical_export_includes_prior_versions_and_pins_the_restore[postgresql]",
        "test_tenant_release.py::test_concurrent_single_use_tenant_release[postgresql]",
    ),
    "redis": ("test_stream_wake.py::test_live_stream_recovers_early_wake_crash_expired_lease_and_duplicate[postgresql]",),
    "native-parity": _NATIVE,
    "optional-dependencies": (_PDF, _FILES, *_CONTAINERS, *_PRINTED, _JWT, *_NATIVE),
}
_ENTRY = re.compile(r"(\w+)\.py::(\w+)(?:\[([\w-]+)\])?")


def problems(gate, report):
    cases = []
    for case in ElementTree.parse(report).iter("testcase"):
        name, _, parameters = case.get("name", "").partition("[")
        passed = not any(case.find(tag) is not None for tag in ("skipped", "failure", "error"))
        cases.append((case.get("classname", "").rpartition(".")[2], name, parameters.removesuffix("]"), passed))
    found = []
    for entry in REQUIRED[gate]:
        module, test, token = _ENTRY.fullmatch(entry).groups()
        selected = [passed for where, name, parameters, passed in cases
                    if (where, name) == (module, test) and (token is None or token in parameters)]
        if not selected:
            found.append("NOT COLLECTED " + entry)
        elif not all(selected):
            found.append("NOT PASSED " + entry)
    return found


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in REQUIRED:
        raise SystemExit("usage: required_tests.py {" + ",".join(REQUIRED) + "} JUNIT_XML")
    missing = problems(sys.argv[1], Path(sys.argv[2]))
    print("\n".join(missing) or f"All {len(REQUIRED[sys.argv[1]])} required tests ran and passed")
    raise SystemExit(bool(missing))
