from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def test_the_runner_covers_every_postgresql_file_of_the_workflow():
    workflow = (ROOT / ".github" / "workflows" / "enterprise.yml").read_text(encoding="utf-8")
    runner = (ROOT / "scripts" / "qualify_enterprise.ps1").read_text(encoding="utf-8")
    tenant = set(re.findall(r"tests/test_\w+\.py", workflow.split("  tenant:\n")[1].split("  optional-dependencies:\n")[0]))
    gate = set(re.findall(r"tests/test_\w+\.py", runner.split("$steps['postgres'] =")[1].split("$steps['redis'] =")[0]))
    assert len(tenant) > 30 and tenant <= gate
    assert all((ROOT / "backend" / name).is_file() for name in gate)


def test_compose_accepts_images_only_by_digest_and_hardens_every_service():
    text = (ROOT / "compose.enterprise.yaml").read_text(encoding="utf-8")
    images = re.findall(r"^ +image: (.+)$", text, re.MULTILINE)
    # The digest is a variable of its own after a fixed "@sha256:", so a tag alone can never be a complete reference.
    assert images and all(re.fullmatch(r"\$\{\w+:\?[^}]+\}@sha256:\$\{\w+_SHA256:\?[^}]+\}", image) for image in images)
    hardened = text.split("x-hardened: &hardened\n")[1].split("\n\n")[0]
    for line in ("read_only: true", "cap_drop: [ALL]", "security_opt: [no-new-privileges:true]"):
        assert line in hardened
    assert "<<: *hardened" in text.split("x-runtime: &runtime\n")[1].split("\n\n")[0]
    services = re.findall(r"^  ([\w-]+):\n((?:    .+\n)+)", text.split("\nservices:\n")[1].split("\nnetworks:\n")[0], re.MULTILINE)
    assert {"postgres", "api", "worker", "witness"} <= {name for name, _ in services}
    for name, body in services:
        assert "<<: *runtime" in body or ("<<: *hardened" in body and "    user: " in body), name
        assert "privileged" not in body and "cap_add" not in body, name
