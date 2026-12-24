import httpx
import pytest
from fastapi.testclient import TestClient

from app.content_views import Inspection
from app.document_transport import RemoteDocumentExtractor, create_document_app
from app.enterprise_inspect import LIMITS, _extract
from app.errors import Indeterminate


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

