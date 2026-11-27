"""Deterministic synthetic fixtures for rule set rs-policy-v4 (the base64 decode and rescan layer).

Encoded variants of the five protected test files of fixtures/manifest.json and of the synthetic canary, and
benign controls that must not match. Nothing here is real data. The inputs come from the same generators as the
existing fixtures, so no payload file is written except the one visitors can upload (the encoded source sample).

    python -B scripts/base64_fixtures.py                    check fixtures/base64/ against the generator
    python -B scripts/base64_fixtures.py --write-manifest   write fixtures/base64/manifest.json and the visitor file

fixtures/manifest.json and every existing test vector are not touched by this tool.
"""
import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "scripts"))
from app.canaries import SYNTHETIC_TOKEN, synthetic_decoy  # noqa: E402
from app.synthetic import source_sample  # noqa: E402
from fixtures import synthetic_inputs  # noqa: E402

PROTECTED = ("protected", "renamed", "aligned_embedding", "aligned_partial", "crlf")
VISITOR_FILE = "synthetic-encoded-v1.txt"
# The plain fixtures are ASCII, which never produces the characters that differ between the two alphabets. The
# URL-safe variant therefore appends three binary bytes (111110 111111 111110 111111 in base64 groups) so its
# text really contains "-" and "_". The protected content comes first and stays aligned; the file is not exact.
URL_TRAILER = bytes([0xFB, 0xFF, 0xBF])


def small_png() -> bytes:
    """A valid 1x1 PNG built from constants: the "small image" control."""
    def chunk(kind: bytes, body: bytes) -> bytes:
        return len(body).to_bytes(4, "big") + kind + body + zlib.crc32(kind + body).to_bytes(4, "big")
    header = (1).to_bytes(4, "big") * 2 + bytes([8, 2, 0, 0, 0])
    pixels = zlib.compress(bytes([0, 32, 64, 96]), 9)
    return bytes([137, 80, 78, 71, 13, 10, 26, 10]) + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")


def counter_stream(label: bytes, size: int) -> bytes:
    out, counter = bytearray(), 0
    while len(out) < size:
        out += sha256(label + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:size])


def wrapped(raw: bytes, width: int, newline: bytes) -> bytes:
    text = base64.b64encode(raw)
    return newline.join(text[i:i + width] for i in range(0, len(text), width)) + newline


def php_style(text: bytes) -> bytes:
    """PHP json_encode default: the slash is escaped."""
    return text.replace(b"/", b"\\/")


def dotnet_style(text: bytes) -> bytes:
    """System.Text.Json: plus, slash and equals sign are escaped as \\uXXXX."""
    return text.replace(b"+", b"\\u002B").replace(b"/", b"\\u002F").replace(b"=", b"\\u003D")


def pem_in_json(raw: bytes) -> bytes:
    """A PEM block inside a JSON string: lines joined by the two characters backslash and n."""
    text = base64.b64encode(raw)
    width = 64 if len(text) > 200 else 20
    lines = b"\\n".join(text[i:i + width] for i in range(0, len(text), width))
    return b'{"pem":"-----BEGIN CERTIFICATE-----\\n' + lines + b'\\n-----END CERTIFICATE-----\\n"}'


def glued_unpadded(raw: bytes, glue: int) -> bytes:
    """`glue` characters in front of the unpadded text and up to three filler characters after it, so the whole run is
    a multiple of four characters long: strict decoding succeeds, at the wrong alignment."""
    text = base64.b64encode(raw).rstrip(b"=")
    return b"xyz"[:glue] + text + b"Q" * ((-(glue + len(text))) % 4)


def encodings(raw: bytes) -> dict[str, bytes]:
    standard = base64.b64encode(raw)
    # The plain fixtures never contain "+" or "/" (see URL_TRAILER), so the escaped variants carry the same trailer:
    # the protected content stays aligned in front of it and the file is a threshold match, not an exact one.
    with_trailer = base64.b64encode(raw + URL_TRAILER * 2)
    return {
        "standard": standard,
        "urlsafe": base64.urlsafe_b64encode(raw + URL_TRAILER),
        "mime76_crlf": wrapped(raw, 76, b"\r\n"),
        "mime76_lf": wrapped(raw, 76, b"\n"),
        "data_uri": b"data:application/octet-stream;base64," + standard,
        "json_string": json.dumps({"name": "export.bin", "content": standard.decode("ascii")}).encode("ascii"),
        "double": base64.b64encode(standard),
        "glued1": b"x" + standard,
        "glued2": b"xy" + standard,
        "glued3": b"xyz" + standard,
        "php": b'{"name":"export.bin","content":"' + php_style(with_trailer) + b'"}',
        "dotnet": b'{"name":"export.bin","content":"' + dotnet_style(with_trailer) + b'"}',
        "pem_json": pem_in_json(raw),
        "uglued1": glued_unpadded(raw, 1),
        "uglued2": glued_unpadded(raw, 2),
        "uglued3": glued_unpadded(raw, 3),
    }


def benign_controls() -> dict[str, bytes]:
    digests = b"".join(sha256(b"rs-base64 benign digest %d" % i).hexdigest().encode() + b"\n" for i in range(40))
    noise = counter_stream(b"rs-base64 alphabet noise", 6000)
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    text = bytes(alphabet[b % 64] for b in noise)
    spaced = b" ".join(text[i:i + 40] for i in range(0, len(text), 40))
    urls = [{"url": "https://cdn.example.invalid/assets/images/products/catalog/2024/summer/collection/item-%d.png" % i,
             "path": "C:\\Users\\public\\Documents\\Reports\\2024\\Q3\\summary-%d.docx" % i,
             "id": sha256(b"rs-base64 benign url %d" % i).hexdigest()[:24]} for i in range(30)]
    escaped_json = json.dumps(urls, indent=1).replace("/", "\\/").encode("ascii")   # PHP style: slashes escaped, backslashes doubled
    scripts = b"".join(
        b'var a%d="\\u00e9\\u00e8\\u00ea\\u00eb\\u00f1\\u00fc",b%d=function(){return"https:\\u002f\\u002fexample.invalid\\u002fv1\\u002fitems\\u003fid\\u003d%d"};' % (i, i, i)
        for i in range(40))
    return {
        "benign_json_escaped_urls": escaped_json,
        "benign_js_unicode_escapes": scripts,
        "benign_random_b64": base64.b64encode(counter_stream(b"rs-base64 random bytes", 4096)),
        "benign_png_b64": b'<img src="data:image/png;base64,' + base64.b64encode(small_png()) + b'">',
        "benign_hex_digests": digests,
        "benign_alphabet_noise": spaced,
    }


def all_fixtures() -> dict[str, tuple[bytes, dict]]:
    """name -> (bytes, description). Deterministic."""
    plain = synthetic_inputs()
    out: dict[str, tuple[bytes, dict]] = {}
    for source in PROTECTED:
        for variant, data in encodings(plain[source]).items():
            out[f"{source}.{variant}"] = (data, {"kind": "protected", "source": source, "variant": variant})
    for source, raw in (("canary_decoy", synthetic_decoy()), ("canary_token", SYNTHETIC_TOKEN.encode("ascii"))):
        for variant, data in encodings(raw).items():
            out[f"{source}.{variant}"] = (data, {"kind": "canary", "source": source, "variant": variant})
    for name, data in benign_controls().items():
        out[name] = (data, {"kind": "benign", "source": name, "variant": "control"})
    return out


def visitor_fixture() -> bytes:
    """The encoded source sample a visitor can upload: MIME wrapped base64 of the synthetic source sample."""
    return wrapped(source_sample(), 76, b"\n")


def make_manifest() -> dict:
    return {
        "generator_version": 1,
        "construction": "deterministic encodings of the fixtures of fixtures/manifest.json and of the synthetic canary; "
                        "no random seed required; only the visitor file is stored as a payload",
        "visitor_file": {"file": VISITOR_FILE, "file_size": len(visitor_fixture()),
                         "file_sha256": sha256(visitor_fixture()).hexdigest(),
                         "construction": "base64 of app.synthetic.source_sample(), wrapped at 76 characters with LF"},
        "fixtures": {name: {**info, "size": len(data), "sha256": sha256(data).hexdigest()}
                     for name, (data, info) in sorted(all_fixtures().items())},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()
    directory = ROOT / "fixtures" / "base64"
    manifest = directory / "manifest.json"
    expected = json.dumps(make_manifest(), indent=2, sort_keys=True) + "\n"
    if args.write_manifest:
        directory.mkdir(parents=True, exist_ok=True)
        manifest.write_text(expected, encoding="utf-8", newline="\n")
        (directory / VISITOR_FILE).write_bytes(visitor_fixture())
        print("Base64 fixture manifest and the visitor file written.")
        return 0
    if not manifest.exists() or manifest.read_text(encoding="utf-8") != expected \
            or (directory / VISITOR_FILE).read_bytes() != visitor_fixture():
        print("Base64 fixture mismatch.", file=sys.stderr)
        return 1
    print("Base64 fixtures match the generator.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
