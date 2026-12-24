"""Bounded stdin/stdout adapters for an externally isolated worker.

The gateway does not launch this process. Its supervisor must enforce network, filesystem,
memory, process, CPU, scratch and wall-time limits before any untrusted input is accepted.
"""

import logging
import subprocess
import sys
import tempfile

from .errors import Indeterminate


MAX_INPUT = 1024 * 1024
MAX_TEXT = 128 * 1024
SEPARATOR = b"\x00"
MAX_IMAGE_PIXELS = 4 * 1024 * 1024
OCR_SECONDS = 5  # below the time the supervisor gives the container


def _append(output, text):
    part = text.encode("utf-8")
    if len(output) + len(part) > MAX_TEXT:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    output.extend(part)


def _joined(body, more):
    """The text a reader sees first, then the additional text. No text contains the separator."""
    return body + (SEPARATOR + more if more else b"")


def _docx(data):
    from .document_package import extract_docx

    return _joined(*extract_docx(data, _append))


def _pdf(data):
    from .document_pdf import extract_pdf

    return _joined(*extract_pdf(data, _append))


def _ocr_png(data):
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"):
        raise Indeterminate("DOCUMENT_MALFORMED")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    if not 0 < width * height <= MAX_IMAGE_PIXELS:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    # The supervisor supplies a size-limited private scratch mount and an operator-installed offline engine.
    try:
        with tempfile.TemporaryFile() as output:
            result = subprocess.run(("tesseract", "stdin", "stdout", "-l", "eng"), input=data, stdout=output,
                                    stderr=subprocess.DEVNULL, timeout=OCR_SECONDS, check=False)
            if result.returncode:
                raise Indeterminate("DOCUMENT_INCOMPLETE")
            output.seek(0)
            payload = output.read(MAX_TEXT + 1)
    except subprocess.TimeoutExpired:
        raise Indeterminate("DOCUMENT_EXHAUSTED") from None
    except OSError:
        raise Indeterminate("DOCUMENT_UNAVAILABLE") from None
    return payload


def extract(kind: str, data: bytes) -> bytes:
    if len(data) > MAX_INPUT:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    adapter = {"docx": _docx, "pdf": _pdf, "ocr-png": _ocr_png}.get(kind)
    if adapter is None:
        raise Indeterminate("DOCUMENT_UNSUPPORTED")
    result = adapter(data)
    if len(result) > MAX_TEXT:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    try:
        if not result.decode("utf-8").partition("\x00")[0].strip():
            raise Indeterminate("DOCUMENT_INCOMPLETE")
    except UnicodeError:
        raise Indeterminate("DOCUMENT_INCOMPLETE") from None
    return result


def main():
    logging.disable(logging.CRITICAL)
    try:
        if len(sys.argv) != 2:
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        result = extract(sys.argv[1], sys.stdin.buffer.read(MAX_INPUT + 1))
    except Indeterminate as error:
        print(error.code, file=sys.stderr)
        return 2
    except Exception:
        print("DOCUMENT_INCOMPLETE", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
