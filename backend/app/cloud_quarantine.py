"""Version-pinned intake and conditional delivery through private Azure Blob containers.

httpx is imported where it is used: migrations load this module in images that do not install it.
"""

from base64 import b64encode
from email.utils import formatdate
from hashlib import md5, sha256
from hmac import compare_digest
import re
from time import monotonic
from uuid import UUID

from .errors import DomainError
from .settings import MAX_UPLOAD_BYTES


VERSION_ID = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z", re.ASCII)
CONTAINER = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")


def lifecycle_policy(quarantine, publication, quarantine_days, publication_days, version_grace_days):
    """Build a scoped policy for an operator to review and apply on a dedicated account."""
    if (quarantine == publication or not all(CONTAINER.fullmatch(name) for name in (quarantine, publication))
            or any(type(value) is not int or not 1 <= value <= 365
                   for value in (quarantine_days, publication_days, version_grace_days))):
        raise ValueError("Retention requires distinct private containers and bounded ages")
    return {"rules": [
        {"name": label, "enabled": True, "type": "Lifecycle", "definition": {
            "filters": {"blobTypes": ["blockBlob"], "prefixMatch": [container + "/"]},
            "actions": {"baseBlob": {"delete": {"daysAfterModificationGreaterThan": days}},
                        "version": {"delete": {"daysAfterCreationGreaterThan": days + version_grace_days}}},
        }}
        for label, container, days in (("quarantine-retention", quarantine, quarantine_days),
                                       ("publication-retention", publication, publication_days))
    ]}


class AzureQuarantine:
    """Only GET is implemented. The provider token needs read access to this dedicated container."""

    def __init__(self, account, container, credential, *, transport=None):
        if not re.fullmatch(r"[a-z0-9]{3,24}", account) or not CONTAINER.fullmatch(container):
            raise ValueError("Invalid quarantine account or container")
        if not callable(credential):
            raise ValueError("Quarantine requires a scoped read credential provider")
        self._credential, self._transport = credential, transport
        self.namespace = f"{account}/{container}"
        self._base = f"https://{account}.blob.core.windows.net/{container}/"

    def capture(self, object_id, version, size, expected):
        if (str(UUID(object_id)) != object_id or not VERSION_ID.fullmatch(version)
                or type(size) is not int or not 0 < size <= MAX_UPLOAD_BYTES or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise DomainError("INVALID_CLOUD_SNAPSHOT", 422)
        data, _ = self._read(object_id, version, size, expected)
        return data

    def _headers(self):
        token = self._credential()
        if type(token) is not str or not re.fullmatch(r"[A-Za-z0-9._~-]{16,8192}", token):
            raise DomainError("CLOUD_SNAPSHOT_UNAVAILABLE", 503)
        return {"Authorization": "Bearer " + token, "x-ms-version": "2023-11-03", "x-ms-date": formatdate(usegmt=True),
                "Accept-Encoding": "identity"}

    def _client(self):
        import httpx

        return httpx.Client(transport=self._transport, trust_env=False, follow_redirects=False, timeout=5.0)

    def _read(self, object_id, version, size, expected, marker=None):
        import httpx

        cutoff = monotonic() + 12
        payload = bytearray()
        running = sha256()
        try:
            with self._client() as client:
                params = {"versionid": version} if version is not None else None
                with client.stream("GET", self._base + object_id + ".blob", params=params, headers=self._headers()) as response:
                    if response.status_code == 404 and marker is not None and version is None:
                        return None, None
                    if response.status_code == 404 and version is not None:
                        raise DomainError("CLOUD_SNAPSHOT_VERSION_MISSING", 503)
                    if response.status_code != 200:
                        raise DomainError("CLOUD_SNAPSHOT_UNAVAILABLE", 503)
                    actual = response.headers.get("x-ms-version-id", "")
                    if (not VERSION_ID.fullmatch(actual) or (version is not None and actual != version)
                            or (marker is not None and response.headers.get("x-ms-meta-release") != marker)
                            or response.headers.get("content-length") != str(size)
                            or response.headers.get("content-encoding", "identity") != "identity"):
                        raise DomainError("CLOUD_SNAPSHOT_MISMATCH", 409)
                    for chunk in response.iter_raw(chunk_size=65536):
                        if len(payload) + len(chunk) > size or monotonic() > cutoff:
                            raise DomainError("CLOUD_SNAPSHOT_MISMATCH", 409)
                        payload.extend(chunk)
                        running.update(chunk)
        except (httpx.HTTPError, OSError, UnicodeError):
            raise DomainError("CLOUD_SNAPSHOT_UNAVAILABLE", 503) from None
        if len(payload) != size or not compare_digest(running.hexdigest(), expected) or monotonic() > cutoff:
            raise DomainError("CLOUD_SNAPSHOT_MISMATCH", 409)
        return bytes(payload), actual


    def _create(self, identifier, data, marker):
        import httpx

        try:
            headers = self._headers() | {"If-None-Match": "*", "x-ms-blob-type": "BlockBlob",
                                         "x-ms-meta-release": marker, "Content-Type": "application/octet-stream",
                                         "Content-MD5": b64encode(md5(data, usedforsecurity=False).digest()).decode("ascii")}
            with self._client() as client:
                headers["Content-Length"] = str(len(data))
                chunks = (data[start:start + 65536] for start in range(0, len(data), 65536))
                with client.stream("PUT", self._base + identifier + ".blob", headers=headers, content=chunks) as response:
                    if response.status_code != 201:
                        raise DomainError("CLOUD_PUBLICATION_UNCONFIRMED", 503)
                    version = response.headers.get("x-ms-version-id", "")
        except (httpx.HTTPError, OSError, UnicodeError):
            raise DomainError("CLOUD_PUBLICATION_UNCONFIRMED", 503) from None
        if not VERSION_ID.fullmatch(version):
            raise DomainError("CLOUD_PUBLICATION_UNCONFIRMED", 503)
        return version


class AzurePublication(AzureQuarantine):
    """Write once to the configured container and verify the exact committed version."""

    def publish(self, identifier, data, expected, event):
        if (str(UUID(identifier)) != identifier or not 0 < len(data) <= MAX_UPLOAD_BYTES
                or not compare_digest(sha256(data).hexdigest(), expected)):
            raise DomainError("CONNECTOR_CONTENT_MISMATCH", 409)
        marker = sha256(event.encode("ascii")).hexdigest()
        version = self._create(identifier, data, marker)
        return self._read(identifier, version, len(data), expected, marker)[1]

    def observe(self, identifier, size, expected, event):
        if (str(UUID(identifier)) != identifier or type(size) is not int or not 0 < size <= MAX_UPLOAD_BYTES
                or not re.fullmatch(r"[0-9a-f]{64}", expected)):
            raise DomainError("CONNECTOR_CONTENT_MISMATCH", 409)
        marker = sha256(event.encode("ascii")).hexdigest()
        _, version = self._read(identifier, None, size, expected, marker)
        if version is None:
            return None
        return self._read(identifier, version, size, expected, marker)[1]
