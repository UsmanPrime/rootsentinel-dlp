"""Read an ordinary PDF: page text, annotations, bookmarks, properties and tags.

Every object in the file is visited. Strings go to the additional text. A stream must be of a known kind, and one that
could show something this reader cannot read (a picture, an attachment, a script, a form, an unmapped font) stops the
extraction. Font programs, character maps, functions and colour profiles must look like what they are called, and every
readable run of characters inside them is reported. Letters drawn as plain shapes cannot be told
from other drawings. The file itself is walked from its first byte to its last, and a byte that belongs to no object, table,
comment or marker stops the extraction.
"""

from io import BytesIO
import re
import zlib

from .errors import Indeterminate


MAX_PAGES = 16
MAX_STREAM = 256 * 1024
MAX_OBJECTS = 20_000
MAX_FORMS = 64
MAX_DECODED = 8 * 1024 * 1024
_BLANK = b"\x00\t\n\x0c\r "
_GAP = re.compile(rb"[\x00\t\n\x0c\r ]*+")
_REMARKS = re.compile(rb"(?:[\x00\t\n\x0c\r ]++|%[^\r\n]*+)*+")
_LINE = re.compile(rb"%([^\r\n]*+)")
_TABLE = re.compile(rb"xref[\x00\t\n\x0c\r ]++(?:[0-9]{1,10} ++[0-9]{1,10}[\x00\t\n\x0c\r ]++(?:[0-9]{10} [0-9]{5} [nf][\r\n ]{1,2}+)*+)++"
                    rb"[\x00\t\n\x0c\r ]*+trailer")
_START = re.compile(rb"startxref[\x00\t\n\x0c\r ]++[0-9]{1,10}(?=[\x00\t\n\x0c\r ])")
# A comment, a word or a name, or the start of a literal string.
_TOKEN = re.compile(rb"%[^\r\n]*+|\(|/?[^\x00\t\n\x0c\r ()<>\[\]{}/%]++")
_PARENTHESIS = re.compile(rb"\\.|[()]", re.DOTALL)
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
_PAINTS = frozenset({b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*", b"S", b"s", b"sh"})


def _unsupported():
    return Indeterminate("DOCUMENT_UNSUPPORTED")


def _tokens(data, position, stop):
    """Comments, words and names in one pass. Literal strings are skipped, whatever they contain."""
    while (match := _TOKEN.search(data, position, stop)) is not None:
        position = match.end()
        if data[match.start()] != 0x28:
            yield match
            continue
        depth = 1
        while depth:
            part = _PARENTHESIS.search(data, position, stop)
            if part is None:
                raise Indeterminate("DOCUMENT_MALFORMED")
            position = part.end()
            depth += {b"(": 1, b")": -1}.get(part[0], 0)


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
        for match in _tokens(data, 0, len(data)):
            if data[match.start()] == 0x25:
                self.value(match[0][1:].decode("latin-1"))

    def remark(self, text, *, binary=False):
        """A comment of the file itself. Most files have one with a few bytes above 127 after the header."""
        if binary and sum(byte > 127 for byte in text) <= 8:
            text = bytes(byte if byte < 128 else 32 for byte in text)
        text = text.decode("utf-8").replace("\t", " ")
        if not text.isprintable():
            raise _unsupported()
        if not re.fullmatch(r"PDF-[0-9]\.[0-9] *", text):
            self.value(text)

    def single(self, start, stop):
        """The one value between two positions."""
        for match in _tokens(self.data, start, stop):
            if self.data[match.start()] == 0x25:
                self.remark(match[0][1:])
        content = BytesIO(self.data[_REMARKS.match(self.data, start, stop).end():stop] + b"\n")
        item = self.g.read_object(content, self.reader)
        if _REMARKS.fullmatch(content.read()) is None:
            raise _unsupported()
        return item

    def layout(self, known):
        """Walk the file. ``known`` maps the position of each object of the cross reference to its number."""
        data, position, finished, comments, seen = self.data, 0, False, 0, set()
        while (position := _GAP.match(data, position).end()) < len(data):
            finished = False
            if data[position] == 0x25:
                line = _LINE.match(data, position)
                position = line.end()
                if line[1].rstrip(_BLANK) == b"%EOF":
                    finished = True
                else:
                    comments += 1
                    self.remark(line[1], binary=comments == 2 and not seen)
            elif position in known:
                seen.add(position)
                position = self.stored(known[position], _OBJECT.match(data, position).end())
            elif (table := _TABLE.match(data, position)) is not None:
                position = next((match.start() for match in _tokens(data, table.end(), len(data)) if match[0] == b"startxref"), None)
                if position is None:
                    raise Indeterminate("DOCUMENT_MALFORMED")
                self.visit(self.single(table.end(), position))
            elif (start := _START.match(data, position)) is not None:
                position = start.end()
            else:
                raise _unsupported()
        if not finished or seen != known.keys():
            raise _unsupported()

    def stored(self, identity, start):
        """One object from its first byte to its last. Return the position after it."""
        data = self.data
        end = next((match for match in _tokens(data, start, len(data)) if match[0] in (b"endobj", b"stream")), None)
        if end is None:
            raise Indeterminate("DOCUMENT_MALFORMED")
        self.single(start, end.start())
        if end[0] == b"endobj":
            return end.end()
        item = self.g.IndirectObject(*identity, self.reader).get_object()
        line = re.compile(rb"\r\n|\n|\r").match(data, end.end())
        if line is None or not isinstance(item, self.g.StreamObject):
            raise Indeterminate("DOCUMENT_MALFORMED")
        content = item._data
        after = line.end() + len(content)
        close = _GAP.match(data, after).end()
        if data[line.end():after] != content or data[close:close + 9] != b"endstream":
            raise Indeterminate("DOCUMENT_MALFORMED")
        self.encoded(item, content)
        rest = _REMARKS.match(data, close + 9).end()
        if data[rest:rest + 6] != b"endobj":
            raise _unsupported()
        self.remarks(close + 9, rest)
        return rest + 6

    def remarks(self, start, stop):
        for match in _tokens(self.data, start, stop):
            self.remark(match[0][1:])

    @staticmethod
    def encoded(item, data):
        """Compressed or encoded content must end where its encoding ends."""
        from pypdf.filters import ASCII85Decode, ASCIIHexDecode

        names = item.get("/Filter", [])
        names = [names] if isinstance(names, str) else [name.get_object() for name in names]
        for position, name in enumerate(names):
            if name in ("/FlateDecode", "/Fl"):
                inflate = zlib.decompressobj()
                inflate.decompress(data, MAX_DECODED)
                if not inflate.eof:
                    raise Indeterminate("DOCUMENT_EXHAUSTED" if inflate.unconsumed_tail else "DOCUMENT_MALFORMED")
                if inflate.unused_data.strip(_BLANK) or position != len(names) - 1:
                    raise _unsupported()
            elif name in ("/ASCII85Decode", "/A85", "/ASCIIHexDecode", "/AHx"):
                reader, mark = (ASCII85Decode, b"~>") if name in ("/ASCII85Decode", "/A85") else (ASCIIHexDecode, b">")
                end = data.find(mark)
                if end < 0 or data[end + len(mark):].strip(_BLANK):
                    raise _unsupported()
                data = reader.decode(data[:end + len(mark)])
            else:
                raise _unsupported()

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
        offsets, numbers = {}, set()
        for generation, entries in reader.xref.items():
            for number, offset in entries.items():
                if generation == 65535 or offset == 0:
                    continue
                match = _OBJECT.search(self.data, max(0, offset - 1), offset + 40)
                if match is None:
                    raise Indeterminate("DOCUMENT_MALFORMED")
                offsets[match.start()] = (number, generation)
                numbers.add((number, generation))
        if len(offsets) > MAX_OBJECTS:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        self.layout(offsets)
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
                if name == "/ID" and isinstance(value, g.ArrayObject):
                    self.identity(value)
                else:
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

    def identity(self, value):
        """The two identifiers of a file are digests. One that is readable, or longer, is something else."""
        for entry in list.__iter__(value):
            data = getattr(entry, "original_bytes", None)
            if data is None or len(data) > 64:
                raise _unsupported()
            self.runs(data)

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
        self.shown, self.painted = [], bool(page.get("/Annots"))
        while pending:
            contents, resources, above = pending.pop()
            if contents is None:
                continue  # a page without content
            named = (resources.get_object().get("/XObject", {}) if resources is not None else {})
            named = named.get_object() if hasattr(named, "get_object") else named
            for operands, operator in self.operations(contents):
                if operator == b"INLINE IMAGE":
                    raise _unsupported()
                self.painted |= operator in _PAINTS
                if operator in _SHOWN:
                    self.shown += [entry for operand in operands for entry in (operand if isinstance(operand, list) else [operand])
                              if isinstance(entry, (g.TextStringObject, g.ByteStringObject))]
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

    def blank(self, text):
        """True when the page that ``forms`` has just read shows nothing. Only the blank of an empty paragraph may be drawn: one
        character again and again that was read as white space."""
        codes = b"".join(entry.original_bytes for entry in self.shown)
        return not (self.painted or text.strip()) and (not codes or bool(text) and any(
            codes == codes[:size] * (len(codes) // size) for size in (1, 2)))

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
            data, marker = item.get_data(), re.compile(rb"<\?xpacket[^<>]*\?>")
            for packet in marker.findall(data):
                self.value(packet.decode("utf-8"))
            self.value(marker.sub(b" ", data).decode("utf-8"))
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
        self.visit(reader.trailer)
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
            if not text.strip() and not self.blank(text):
                raise Indeterminate("DOCUMENT_INCOMPLETE")  # something is drawn that is not text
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
    except (PyPdfError, UnicodeError, TypeError, ValueError, KeyError, AttributeError, IndexError, RecursionError,
            NotImplementedError, zlib.error):
        raise Indeterminate("DOCUMENT_MALFORMED") from None
