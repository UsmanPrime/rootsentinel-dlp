import random
from hashlib import sha256
import json
from pathlib import Path
from runpy import run_path
import sys
from types import SimpleNamespace

import pytest

from app.crypto import cdc, cdc_native


def test_python_cdc_reference_is_the_default_without_the_extension():
    data = b"Synthetic CDC calibration." * 500
    assert cdc_native.cut_points(data) == cdc.cut_points(data)


def test_native_cdc_matches_reference_across_sizes_and_partitions():
    pytest.importorskip("_rootsentinel_cdc", exc_type=ModuleNotFoundError)
    randomizer = random.Random(725)
    sizes = (0, 1, 511, 512, 513, 2047, 2048, 2049, 8191, 8192, 8193, 32768, 1048576)
    for size in sizes:
        for data in (randomizer.randbytes(size), b"A" * size, (bytes(range(256)) * 4096)[:size]):
            partitions = []
            position = 0
            while position < len(data):
                end = position + randomizer.randint(1, 8192)
                partitions.append(data[position:end])
                position = end
            assert cdc_native.cut_points(b"".join(partitions), backend="native") == cdc.cut_points(data)


def test_native_cdc_matches_published_boundaries_and_chunk_hashes():
    native = pytest.importorskip("_rootsentinel_cdc", exc_type=ModuleNotFoundError)
    root = Path(__file__).resolve().parents[2]
    vectors = json.loads((root / "fixtures" / "cdc-vectors.json").read_bytes())["cases"]
    inputs = run_path(str(root / "scripts" / "cdc_vectors.py"))["inputs"]()
    for name, (_, data) in inputs.items():
        cuts = cdc_native.cut_points(data, backend="native")
        assert cuts == vectors[name]["cut_points"]
        assert [sha256(data[start:end]).hexdigest() for start, end in zip([0, *cuts], cuts)] == vectors[name]["chunk_sha256"]
    with pytest.raises(ValueError, match="Invalid CDC input or sizes"):
        native.cut_points(b"synthetic", cdc.GEAR, (0, 2048, 8192), (cdc.MASK_S, cdc.MASK_L))


def test_qualified_auto_falls_back_only_when_module_is_absent(monkeypatch):
    data = b"synthetic fallback input"
    monkeypatch.setitem(sys.modules, "_rootsentinel_cdc", None)
    assert cdc_native.cut_points(data, backend="auto", qualified_native=True) == cdc.cut_points(data)
    monkeypatch.setitem(sys.modules, "_rootsentinel_cdc", SimpleNamespace(cut_points=lambda *_args: [0]))
    with pytest.raises(ValueError, match="invalid cuts"):
        cdc_native.cut_points(data, backend="auto", qualified_native=True)


@pytest.mark.parametrize("installed", [False, True], ids=("adapter-contract", "compiled-extension"))
def test_native_backend_is_used_by_gateway_scanning(system, login, monkeypatch, installed):
    from dataclasses import replace

    from fastapi.testclient import TestClient

    from app.api import create_app
    from .test_enterprise_transforms import policy
    from .test_gateway import submit

    if installed:
        module = pytest.importorskip("_rootsentinel_cdc", exc_type=ModuleNotFoundError)
        native = module.cut_points
    else:
        module = SimpleNamespace(cut_points=lambda data, *_args: cdc.reference_cut_points(data))
        monkeypatch.setitem(sys.modules, "_rootsentinel_cdc", module)
        native = module.cut_points
    invoked = []

    def track(data, *args):
        invoked.append(len(data))
        return native(data, *args)

    monkeypatch.setattr(module, "cut_points", track)
    settings = replace(system[0], enterprise_detection_enabled=True)
    app = create_app(settings, cdc_backend="native")
    with TestClient(app, base_url=settings.origin) as client:
        client.headers["origin"] = settings.origin
        login(client)
        assert policy(client).status_code == 201
        payload = b"Synthetic public test text. " * 220
        result = submit(client, payload).json()
        assert result["state"] == "ALLOWED"
        assert len(payload) in invoked
    assert cdc_native.active_backend.get() == "python"
