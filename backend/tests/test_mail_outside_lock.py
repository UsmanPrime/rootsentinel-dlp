"""A message is inspected before the tenant lock, and the result counts only while everything it was checked against is unchanged."""
from email.message import EmailMessage
from email.policy import SMTP

import pytest

from app import synthetic_mail
from app.enterprise_jobs import JobService
from app.tenant_api import PREFIX

from .test_connector_delivery import connector_delivery  # noqa: F401
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import PROTECTED


def message(content=b"Synthetic public attachment"):
    mail = EmailMessage(policy=SMTP)
    mail["From"], mail["To"], mail["Subject"] = "sender@example.test", "recipient@example.test", "Synthetic"
    mail.set_content("Synthetic public text")
    mail.add_attachment(content, maintype="application", subtype="octet-stream", filename="note.txt")
    return mail.as_bytes()


@pytest.fixture
def mail(connector_delivery, monkeypatch):
    owner, _, submit, _, _ = connector_delivery
    sent, events = [], []
    monkeypatch.setattr(synthetic_mail, "submit_local", lambda *args: sent.append(args))
    lock, inspect = JobService._tenant_lock, synthetic_mail.inspect_message
    monkeypatch.setattr(JobService, "_tenant_lock", lambda self, s, tenant: (events.append("lock"), lock(self, s, tenant))[1])

    def during(change=None):
        def inspected(*args, **kwargs):
            events.append("inspect")
            inspect(*args, **kwargs)
            if change is not None:
                change()
        monkeypatch.setattr(synthetic_mail, "inspect_message", inspected)

    during()
    _, path, headers, _, _ = submit("SMTP", message())
    events.clear()
    return owner, path, headers, sent, events, during


def test_a_message_is_inspected_before_the_lock_is_taken(mail):
    owner, path, headers, sent, events, _ = mail
    answer = owner.post(path, headers=headers)
    assert answer.status_code == 200 and answer.json()["state"] == "SMTP_ACCEPTED", answer.text
    assert events[0] == "inspect" and events.count("inspect") == 1 and "lock" in events
    assert len(sent) == 1


@pytest.mark.parametrize("change", ["asset", "policy"])
def test_a_change_between_the_inspection_and_the_lock_stops_the_message(mail, tenants, connector_delivery, change):
    """The attachment became a protected file after it was inspected."""
    owner, path, headers, sent, _, during = mail
    tenant, login = tenants[0], tenants[5]

    def protect():
        assert upload(owner, "/assets?label=Late", b"Synthetic public attachment").status_code == 201

    def hold():
        release = next(cell.cell_contents for route in owner.app.routes if route.path.endswith("/release")
                       for cell in route.endpoint.__closure__ if hasattr(cell.cell_contents, "audit_mac"))
        reviewer = login(tenant, "reviewer")
        page = owner.get(PREFIX + "/release-policy").json()
        proposal = owner.post(PREFIX + "/release-policy/proposals", json={
            "allow": False, "base_revision": page["revision"], "seen_action": page["newest_action"]}).json()["id"]
        release.decide((reviewer.cookies["__Host-rs-enterprise"], reviewer.headers["X-CSRF-Token"], reviewer.headers["Origin"]),
                       proposal, True)

    during(protect if change == "asset" else hold)
    refused = owner.post(path, headers=headers)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "TENANT_RELEASE_INELIGIBLE")
    assert sent == []


def test_a_blocked_message_takes_no_lock_and_starts_no_release(mail, connector_delivery):
    owner, _, _, sent, events, _ = mail
    _, path, headers, job, _ = connector_delivery[2]("SMTP", message(PROTECTED))
    events.clear()
    refused = owner.post(path, headers=headers)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "SMTP_ATTACHMENT_BLOCKED")
    assert events == ["inspect"] and sent == []
    assert owner.get(f"{PREFIX}/transfers/{job}").json()["release_started"] is False
