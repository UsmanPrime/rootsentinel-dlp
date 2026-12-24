"""Bounded stdin/stdout adapters for an externally isolated worker.

The gateway does not launch this process. Its supervisor must enforce network, filesystem,
memory, process, CPU, scratch and wall-time limits before any untrusted input is accepted.
"""

import logging
import subprocess
import sys
import tempfile
import zlib

from .errors import Indeterminate


MAX_INPUT = 1024 * 1024
MAX_TEXT = 128 * 1024
SEPARATOR = b"\x00"
MAX_IMAGE_PIXELS = 4 * 1024 * 1024
OCR_SECONDS = 5  # below the time the supervisor gives the container
# The parts of a PNG that hold pixels and how to show them, with their greatest size. Text, camera data, colour profiles
# and unknown parts can carry content that the reader never shows.
_PNG_PARTS = {b"IHDR": 13, b"PLTE": 768, b"tRNS": 256, b"gAMA": 4, b"cHRM": 32, b"sRGB": 1, b"sBIT": 4, b"pHYs": 9, b"bKGD": 6,
              b"hIST": 512, b"tIME": 7, b"IDAT": MAX_INPUT, b"IEND": 0}
_PNG_COLOURS = {0: (1, (1, 2, 4, 8, 16)), 2: (3, (8, 16)), 3: (1, (1, 2, 4, 8)), 4: (2, (8, 16)), 6: (4, (8, 16))}
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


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


def _png_size(header):
    """The number of bytes that the pixels must have before compression."""
    width, height = int.from_bytes(header[:4], "big"), int.from_bytes(header[4:8], "big")
    depth, colour, compression, filtering, interlace = header[8:13]
    channels, depths = _PNG_COLOURS.get(colour, (0, ()))
    if depth not in depths or compression or filtering or interlace > 1:
        raise Indeterminate("DOCUMENT_MALFORMED")
    size = 0
    for left, top, across, down in (_ADAM7 if interlace else ((0, 0, 1, 1),)):
        columns, rows = (width - left + across - 1) // across, (height - top + down - 1) // down
        if columns > 0 and rows > 0:
            size += rows * (1 + (columns * channels * depth + 7) // 8)
    return size


def check_png(data):
    """Account for every byte: known parts, one run of pixel data of the stated size, and nothing after the end."""
    position, seen, previous, pixels = 8, set(), None, []
    while previous != b"IEND":
        size, kind = int.from_bytes(data[position:position + 4], "big"), data[position + 4:position + 8]
        end = position + 12 + size
        if end > len(data):
            raise Indeterminate("DOCUMENT_MALFORMED")
        if kind not in _PNG_PARTS:
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        if (size > _PNG_PARTS[kind] or (kind in seen and not kind == previous == b"IDAT") or (kind == b"IHDR") != (position == 8)
                or zlib.crc32(data[position + 4:end - 4]) != int.from_bytes(data[end - 4:end], "big")):
            raise Indeterminate("DOCUMENT_MALFORMED")
        if kind == b"IDAT":
            pixels.append(data[position + 8:end - 4])
        seen.add(kind)
        previous, position = kind, end
    if position != len(data):
        raise Indeterminate("DOCUMENT_UNSUPPORTED")
    inflate, waiting, expected = zlib.decompressobj(), b"".join(pixels), _png_size(data[16:29])
    try:
        while waiting and not inflate.eof and expected >= 0:
            expected -= len(inflate.decompress(waiting, 65536))
            waiting = inflate.unconsumed_tail
    except zlib.error:
        raise Indeterminate("DOCUMENT_MALFORMED") from None
    if not inflate.eof or inflate.unused_data or expected:
        raise Indeterminate("DOCUMENT_MALFORMED")


def _ocr_png(data):
    if len(data) < 33 or not data.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"):
        raise Indeterminate("DOCUMENT_MALFORMED")
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    if not 0 < width * height <= MAX_IMAGE_PIXELS:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    check_png(data)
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
