from app.tenant_api import PREFIX

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401


def test_one_time_enrollment_heartbeat_revocation_and_tenant_scope(tenants):
    first, other, _, _, _, login = tenants
    admin = login(first, "admin", connectors_enabled=True)
    analyst = login(first, "analyst", connectors_enabled=True)
    outsider = login(other, "analyst", connectors_enabled=True)
    path = PREFIX + "/connectors"
    registration = {"label": "Synthetic browser", "kind": "BROWSER"}
    assert analyst.post(path, json=registration).status_code == 403
    invite = admin.post(path, json=registration)
    assert invite.status_code == 201
    data = invite.json()
    root = path + "/" + data["id"]
    code = {"Authorization": "Bearer " + data["enrollment_code"]}
    assert outsider.post(root + "/enroll", headers=code).status_code == 401
    assert admin.post(root + "/heartbeat", headers=code).status_code == 401
    accepted = admin.post(root + "/enroll", headers=code)
    assert accepted.status_code == 200
    lease = {"Authorization": "Bearer " + accepted.json()["credential"]}
    assert admin.post(root + "/enroll", headers=code).status_code == 401
    assert admin.post(root + "/heartbeat", headers=lease).status_code == 200
    row, = analyst.get(path).json()
    assert row["last_seen"] and set(row) == {"id", "label", "kind", "state", "last_seen"}
    assert outsider.get(path).json() == []
    assert admin.post(root + "/revoke").status_code == 200
    assert admin.post(root + "/heartbeat", headers=lease).status_code == 401
    assert admin.post(root + "/rotate").status_code == 409
