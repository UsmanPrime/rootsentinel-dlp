"""Read an ordinary PDF: page text, annotations, bookmarks, properties and tags.

Every object in the file is visited. Strings go to the additional text. A stream must be of a known kind, and one that
could show something this reader cannot read (a picture, an attachment, a script, a form, an unmapped font) stops the
extraction. Font programs, character maps, functions and colour profiles must look like what they are called, and every
readable run of characters inside them is reported. Letters drawn as plain shapes cannot be told
from other drawings.
"""

from io import BytesIO
import re

from .errors import Indeterminate


MAX_PAGES = 16
MAX_STREAM = 256 * 1024
MAX_OBJECTS = 20_000
MAX_FORMS = 64
_OBJECT = re.compile(rb"(?<![0-9])[0-9]{1,10}[\x00\t\n\x0c\r ]+[0-9]{1,5}[\x00\t\n\x0c\r ]+obj(?![A-Za-z])")
_FORBIDDEN_KEYS = frozenset({"/JS", "/JavaScript", "/EmbeddedFiles", "/EF", "/AA", "/XFA", "/AcroForm", "/RichMediaContent",
                             "/Collection", "/FFilter", "/Encrypt"})
_FORBIDDEN_ACTIONS = frozenset({"/JavaScript", "/Launch", "/SubmitForm", "/ImportData", "/ResetForm", "/GoToR", "/GoToE", "/Movie",
                                "/Sound", "/Rendition", "/RichMediaExecute", "/GoTo3DView", "/Trans", "/Hide"})
_ANNOTATIONS = frozenset({"/Link", "/Text", "/FreeText", "/Highlight", "/Underline", "/StrikeOut", "/Squiggly", "/Popup", "/Line",
                          "/Square", "/Circle", "/Ink", "/Caret", "/Polygon", "/PolyLine"})
_FONT_STREAMS = frozenset({"/FontFile", "/FontFile2", "/FontFile3", "/ToUnicode", "/CIDToGIDMap", "/CIDSet", "/DestOutputProfile"})
_MAGIC = {"/FontFile": (b"%!", b"\x80\x01"), "/FontFile2": (b"\x00\x01\x00\x00", b"true", b"OTTO"), "/FontFile3": (b"\x01\x00", b"OTTO")}
_RUN = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}|(?:\x00[\x20-\x7e]){6,}")
# Literal strings (one level of nested parentheses), hex strings and dictionaries are consumed, so a "%" inside them is no comment.
_COMMENT = re.compile(rb"\((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*\)|<[0-9A-Fa-f\s]*>|%([^\r\n]*)", re.DOTALL)
# Names of the format itself. Every other name of four or more characters is reported.
_NAMES = frozenset("""Type Pages Page Kids Count Catalog Parent MediaBox CropBox Contents Resources Font Subtype Type0 Type1 TrueType
    BaseFont Encoding ToUnicode DescendantFonts FontDescriptor FontFile FontFile2 FontFile3 FontName FontBBox Flags Ascent Descent
    CapHeight ItalicAngle StemV Widths FirstChar LastChar CIDFontType0 CIDFontType2 CIDSystemInfo CIDToGIDMap Registry Ordering
    Supplement Identity WinAnsiEncoding MacRomanEncoding Helvetica Courier Times-Roman Length Length1 Filter FlateDecode ASCII85Decode
    ASCIIHexDecode LZWDecode DecodeParms Size Root Info Prev XRef Index ObjStm First Last Next XObject Form BBox Matrix ExtGState
    ColorSpace DeviceRGB DeviceGray DeviceCMYK ICCBased Pattern Shading ProcSet Text Annot Annots Rect Link Border Dest Outlines
    Title Author Subject Keywords Creator Producer CreationDate ModDate Metadata StructTreeRoot StructElem StructParents ParentTree
    ParentTreeNextKey Nums MarkInfo Marked Lang ViewerPreferences Rotate Tabs Names Dests""".split())
_SHOWN = frozenset({b"Tj", b"TJ", b"'", b'"'})
_SHOWS = frozenset({b"Tj", b"TJ", b"'", b'"', b"Do", b"INLINE IMAGE"})


def _unsupported():
    return Indeterminate("DOCUMENT_UNSUPPORTED")


class _Pdf:
    def __init__(self, data, append):
        from pypdf import PdfReader, generic

        self.data, self.append, self.g = data, append, generic
        self.reader = PdfReader(BytesIO(data), strict=True)
        self.values = {}
        self.known_streams, self.metadata = {}, set()

    def value(self, text):
        text = " ".join("".join(char if char.isprintable() else " " for char in text).split())
        if text:
            self.values.setdefault(text)

    def name(self, text):
        if len(text) > 3 and text not in _NAMES:
            self.value(text)

    def runs(self, data):
        """The readable runs of characters in a stream that has no text of its own."""
        for run in _RUN.findall(data):
            self.value(run.decode("ascii"))
        for run in _WIDE_RUN.findall(data):
            self.value(run.replace(b"\x00", b"").decode("ascii"))

    def comments(self, data):
        for match in _COMMENT.finditer(data):
            if match[1]:
                self.value(match[1].decode("latin-1"))

    def operations(self, item):
        """The operations of a content stream. What it says without showing it is collected."""
        data = item.get_data()
        if len(data) > MAX_STREAM:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        self.comments(data)
        content = item if isinstance(item, self.g.ContentStream) else self.g.ContentStream(item, self.reader)
        for operands, operator in content.operations:
            if operator not in _SHOWN and operator != b"INLINE IMAGE":
                self.name(operator.decode("latin-1"))
                for operand in operands:
                    self.visit(operand)
        return content.operations

    def packed(self, item):
        """An object stream must hold its objects and nothing else."""
        data, first, count = item.get_data(), int(item["/First"]), int(item["/N"])
        numbers = [int(number) for number in data[:first].split()]
        starts = [first + offset for offset in numbers[1::2]]
        if len(numbers) != 2 * count or starts != sorted(starts) or data[first:min(starts, default=first)].strip():
            raise _unsupported()
        self.comments(data)
        for start, stop in zip(starts, [*starts[1:], len(data)]):
            content = BytesIO(data[start:stop])
            self.g.read_object(content, self.reader)
            if content.read().strip():
                raise _unsupported()

    def objects(self):
        """Every object of the file. One that the cross reference no longer names is an earlier version and is refused."""
        reader = self.reader
        offsets, numbers = set(), set()
        for generation, entries in reader.xref.items():
            for number, offset in entries.items():
                if generation == 65535 or offset == 0:
                    continue
                match = _OBJECT.search(self.data, max(0, offset - 1), offset + 40)
                if match is None:
                    raise Indeterminate("DOCUMENT_MALFORMED")
                offsets.add(match.start())
                numbers.add((number, generation))
        if {match.start() for match in _OBJECT.finditer(self.data)} - offsets:
            raise _unsupported()
        packed = {}
        for number, (stream, _) in reader.xref_objStm.items():
            packed[stream] = packed.get(stream, 0) + 1
            numbers.add((number, 0))
        if len(numbers) > MAX_OBJECTS:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        found = {}
        for number, generation in sorted(numbers):
            item = self.g.IndirectObject(number, generation, reader).get_object()
            if isinstance(item, self.g.StreamObject) and item.get("/Type") == "/ObjStm":
                if packed.pop(number, 0) != item.get("/N"):
                    raise _unsupported()
                self.packed(item)
                self.visit(item)
                continue
            if isinstance(item, self.g.StreamObject) and item.get("/Type") == "/XRef":
                self.visit(item)
                continue
            found[number] = item
        if packed:
            raise _unsupported()
        return found

    def visit(self, item, key=None, depth=0):
        """Collect the strings of one object and refuse active or attached content."""
        g = self.g
        if depth > 32:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        if isinstance(item, g.IndirectObject):
            if key in _FONT_STREAMS:
                self.known_streams[item.idnum] = key
            elif key == "/Metadata":
                self.metadata.add(item.idnum)
        elif isinstance(item, g.DictionaryObject):
            if _FORBIDDEN_KEYS & item.keys() or item.get("/S") in _FORBIDDEN_ACTIONS or item.get("/Type") in (
                    "/EmbeddedFile", "/Filespec") or (isinstance(item, g.StreamObject) and "/F" in item):
                raise _unsupported()
            if item.get("/Type") == "/Annot" or ("/Subtype" in item and "/Rect" in item):
                if item.get("/Subtype") not in _ANNOTATIONS:
                    raise _unsupported()
            if item.get("/Type") == "/Font" or "/BaseFont" in item or "/CharProcs" in item:
                self.font(item)
            for name, value in dict.items(item):  # the stored values, with references unresolved
                self.name(name[1:])
                if name != "/ID":
                    self.visit(value, name, depth + 1)
        elif isinstance(item, g.ArrayObject):
            entries = list(list.__iter__(item))
            if len(entries) == 2 and entries[0] == "/ICCBased" and isinstance(entries[1], g.IndirectObject):
                self.known_streams[entries[1].idnum] = "/ICCBased"
            for value in entries:
                self.visit(value, key, depth + 1)
        elif isinstance(item, g.NameObject):
            self.name(item[1:])
        elif isinstance(item, g.TextStringObject):
            self.value(str(item))
        elif isinstance(item, g.ByteStringObject):
            self.value(bytes(item).decode("latin-1"))

    @staticmethod
    def font(font):
        """The text layer is only useful when each code has a known character."""
        kind = font.get("/Subtype")
        if kind in ("/CIDFontType0", "/CIDFontType2") or (kind in ("/Type0", "/Type1", "/MMType1", "/TrueType") and "/ToUnicode" in font):
            return
        if kind not in ("/Type1", "/MMType1", "/TrueType"):
            raise _unsupported()
        encoding = font.get("/Encoding")
        embedded = "/FontDescriptor" in font
        if encoding is None:
            if embedded:
                raise _unsupported()
            return
        differences = encoding.get_object().get("/Differences", ()) if hasattr(encoding.get_object(), "get") else ()
        if differences:
            from pypdf._codecs.adobe_glyphs import adobe_glyphs

            for name in differences:
                if isinstance(name, str) and name != "/.notdef" and name not in adobe_glyphs and not re.fullmatch(
                        r"/uni[0-9A-F]{4}", name):
                    raise _unsupported()

    def forms(self, page):
        """The form objects that a page draws. Their text is part of the page text. A picture is refused."""
        g, drawn, pending = self.g, set(), [(page.get_contents(), page.get("/Resources"), frozenset())]
        while pending:
            contents, resources, above = pending.pop()
            if contents is None:
                raise Indeterminate("DOCUMENT_INCOMPLETE")
            named = (resources.get_object().get("/XObject", {}) if resources is not None else {})
            named = named.get_object() if hasattr(named, "get_object") else named
            for operands, operator in self.operations(contents):
                if operator == b"INLINE IMAGE":
                    raise _unsupported()
                if operator != b"Do":
                    continue
                reference = named.raw_get(operands[0]) if operands and operands[0] in named else None
                form = reference.get_object() if reference is not None else None
                if form is None or form.get("/Subtype") != "/Form" or not isinstance(reference, g.IndirectObject):
                    raise _unsupported()
                if reference.idnum in above or len(drawn) >= MAX_FORMS or len(above) > 4:
                    raise Indeterminate("DOCUMENT_EXHAUSTED")
                if reference.idnum not in drawn:
                    drawn.add(reference.idnum)
                    pending.append((form, form.get("/Resources"), above | {reference.idnum}))
        return drawn

    def stream(self, number, item, read):
        """Accept a stream only when its content was read or cannot show text."""
        if number in read:
            return
        if number in self.known_streams or "/FunctionType" in item or "/ShadingType" in item or "/CMapName" in item:
            data, kind = item.get_data(), self.known_streams.get(number)
            if (kind in _MAGIC and not data.startswith(_MAGIC[kind])) or (kind == "/ICCBased" and data[36:40] != b"acsp") or (
                    kind == "/ToUnicode" and b"begincmap" not in data):
                raise _unsupported()
            self.runs(data)
            return
        if number in self.metadata:
            self.value(re.sub(rb"<\?xpacket[^>]*\?>", b" ", item.get_data()).decode("utf-8"))
            return
        if item.get("/Subtype") == "/Form" or item.get("/PatternType") == 1:
            if not any(operator in _SHOWS for _, operator in self.operations(item)):
                return
        raise _unsupported()

    def run(self):
        reader = self.reader
        if reader.is_encrypted:
            raise Indeterminate("DOCUMENT_ENCRYPTED")
        if len(reader.pages) > MAX_PAGES:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        found = self.objects()
        for item in found.values():
            self.visit(item)
        self.visit(self.g.DictionaryObject({key: value for key, value in dict.items(reader.trailer) if key != "/ID"}))
        body, read = bytearray(), set()
        for page in reader.pages:
            contents = dict.get(page, "/Contents")
            for part in ([contents] if isinstance(contents, self.g.IndirectObject) else list.__iter__(contents or self.g.ArrayObject())):
                target = part.get_object()
                read.add(part.idnum)
                if isinstance(target, self.g.ArrayObject):
                    read.update(entry.idnum for entry in list.__iter__(target))
            read |= self.forms(page)
            text = page.extract_text().replace("\x00", " ")
            if not text.strip():
                raise Indeterminate("DOCUMENT_INCOMPLETE")
            self.append(body, text)
            self.append(body, "\n")
        for number, item in found.items():
            if isinstance(item, self.g.StreamObject):
                self.stream(number, item, read)
        more = bytearray()
        for value in self.values:
            self.append(more, value + "\n")
        return bytes(body), bytes(more)


def extract_pdf(data, append):
    """Return the page text and the additional text."""
    try:
        from pypdf.errors import PyPdfError
    except ImportError:
        raise Indeterminate("DOCUMENT_UNAVAILABLE") from None
    try:
        return _Pdf(data, append).run()
    except (PyPdfError, UnicodeError, TypeError, ValueError, KeyError, AttributeError, IndexError, RecursionError, NotImplementedError):
        raise Indeterminate("DOCUMENT_MALFORMED") from None
