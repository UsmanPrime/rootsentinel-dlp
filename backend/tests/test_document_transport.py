import httpx
import pytest
from fastapi.testclient import TestClient
from dataclasses import replace

from app.api import create_app
from app.checkpoint_trust import ReleaseTrust
from app.content_views import Inspection
from app.document_transport import RemoteDocumentExtractor, create_document_app
from app.enterprise_inspect import LIMITS, _extract
from app.errors import Indeterminate

from .test_checkpoint_trust import signer
from .test_enterprise_transforms import SOURCE, policy
from .test_gateway import release, submit
from .test_profiles import add


IMAGE = "rootsentinel-parser@sha256:" + "a" * 64
TOKEN = "synthetic-document-token-" + "a" * 16


@pytest.mark.parametrize("kind,filename,content", [
    ("pdf", "sample.pdf", b"%PDF-synthetic"),
    ("docx", "sample.docx", b"PK\x03\x04synthetic"),
    ("ocr-png", "sample.png", b"\x89PNG\r\n\x1a\nsynthetic"),
])
def test_qualified_document_transport_feeds_bounded_derived_views(kind, filename, content):
    class Supervisor:
        image = IMAGE

        def extract(self, mode, original):
            assert (mode, original) == (kind, content)
            return b"synthetic parsed text"

    service = TestClient(create_document_app(Supervisor(), TOKEN))
    assert service.post("/v1/extract/" + kind, content=content).status_code == 401

    def send(request):
        reply = service.request(request.method, request.url.path, content=request.read(), headers=request.headers)
        return httpx.Response(reply.status_code, headers=reply.headers, stream=httpx.ByteStream(reply.content))

    transport = httpx.MockTransport(send)
    remote = RemoteDocumentExtractor("https://parser.example.test", IMAGE, TOKEN, transport=transport)
    inspection = Inspection(content, LIMITS)
    _extract(inspection, lambda: None, filename, remote)
    views = inspection.views
    assert views[1].provenance.transform_id == f"rs-document-{kind}-v1"
    unknown_image = RemoteDocumentExtractor("https://parser.example.test", IMAGE[:-1] + "b", TOKEN, transport=transport)
    with pytest.raises(Indeterminate):
        _extract(Inspection(content, LIMITS), lambda: None, filename, unknown_image)


def test_real_gateway_document_match_and_unavailable_parser_never_release(system, login):
    class Endpoint:
        def latest(self, _log):
            raise AssertionError("Denied transfers must never reach the witness")

    class Extractor:
        fail = False

        def extract(self, kind, _raw):
            assert kind == "pdf"
            if self.fail:
                raise Indeterminate("DOCUMENT_UNAVAILABLE")
            return SOURCE

    add(system, "Synthetic PDF protected view", SOURCE)
    witness, _ = signer(1)
    gateway, _ = signer(1)
    settings = replace(system[0], enterprise_detection_enabled=True, independent_release_required=True,
                       transparency_key_file=None)
    extractor = Extractor()
    app = create_app(settings, signing_provider=gateway, release_trust=ReleaseTrust(Endpoint(), (witness.active,)),
                     document_extractor=extractor)
    with TestClient(app, base_url=settings.origin) as client:
        client.headers["origin"] = settings.origin
        login(client)
        assert policy(client).status_code == 201
        item = submit(client, b"%PDF-1.7\nSynthetic PDF fixture\n", filename="sample.pdf").json()
        assert item["state"] == "BLOCKED" and item["reason"] == "INSPECTION_EXACT_PROTECTED_FILE"
        assert release(client, item["id"]).status_code == 409
        extractor.fail = True
        item = submit(client, b"%PDF-1.7\nSynthetic unavailable fixture\n", filename="sample.pdf").json()
        assert item["state"] == "ERROR" and not item["release_eligible"]
        assert release(client, item["id"]).status_code == 409
