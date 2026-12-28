"""Read a Word package: a strict ZIP container, then every XML part.

Nothing is skipped silently. Text goes to the body or to the additional text, names and attribute values of every part go to the
additional text, and a part or element that could show something else (a picture, an object, a macro, linked content)
stops the extraction. The shared reader in zip_inspect keeps its own smaller limits for ordinary archives.
"""

from hashlib import sha256
import re
import zlib

from . import zip_inspect
from .errors import Indeterminate
from .zip_inspect import CENTRAL, EXTRA, LOCAL, ZIP_MAGICS, Member


MAX_PARTS = 64
MAX_PART = 1024 * 1024
MAX_EXPANDED = 4 * 1024 * 1024
MAX_RATIO = 200
MAX_DEPTH = 64
_GROWTH = 0xA220  # Word pads [Content_Types].xml with zero bytes under this identifier

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_M = "{http://schemas.openxmlformats.org/officeDocument/2006/math}"
_STORY = re.compile(r"word/(?:(?:header|footer)\d{0,3}|footnotes|endnotes|comments)\.xml")
_DUMP = re.compile(r"word/(?:styles|stylesWithEffects|settings|webSettings|fontTable|numbering|commentsExtended|commentsIds|"
                   r"commentsExtensible|people)\.xml|word/theme/theme\d{0,3}\.xml|docProps/(?:core|app|custom)\.xml|"
                   r"customXml/item(?:Props)?\d{1,3}\.xml")
_RELS = re.compile(r"(?:|word/|customXml/)_rels/[A-Za-z]{0,24}\d{0,3}(?:\.xml)?\.rels")
_LINKED = frozenset({"officeDocument", "core-properties", "extended-properties", "custom-properties", "thumbnail", "styles",
                     "stylesWithEffects", "settings", "webSettings", "fontTable", "numbering", "theme", "header", "footer",
                     "footnotes", "endnotes", "comments", "commentsExtended", "commentsIds", "commentsExtensible", "people",
                     "customXml", "customXmlProps", "hyperlink"})
# The preview that the default template of python-docx carries. It shows an empty page. No other picture is accepted.
_EMPTY_PREVIEW = "96367138dc44ce09bf2c8f0f8e49348a1478d2c5c0af69bbc2bbc38b63cdcead"

_CONTAINERS = frozenset(_W + name for name in (
    "document", "body", "hdr", "ftr", "footnotes", "footnote", "endnotes", "endnote", "comments", "comment", "p", "r", "hyperlink",
    "ins", "del", "moveFrom", "moveTo", "smartTag", "sdt", "sdtContent", "tbl", "tr", "tc", "fldSimple", "bdo", "dir", "customXml"))
_MARKS = frozenset(_W + name for name in (
    "lastRenderedPageBreak", "bookmarkStart", "bookmarkEnd", "proofErr", "commentRangeStart", "commentRangeEnd", "commentReference",
    "footnoteReference", "endnoteReference", "footnoteRef", "endnoteRef", "annotationRef", "separator", "continuationSeparator",
    "permStart", "permEnd", "fldChar", "pgNum", "moveFromRangeStart", "moveFromRangeEnd", "moveToRangeStart", "moveToRangeEnd",
    "softHyphen", "tblGrid"))
_BREAKS = {_W + "br": "\n", _W + "cr": "\n", _W + "tab": "\t", _W + "ptab": "\t", _W + "noBreakHyphen": "-"}
# Names that this reader knows. Every other name of four or more characters is reported.
_NAMES = frozenset({tag.rpartition("}")[2] for tag in (*_CONTAINERS, *_MARKS, *_BREAKS)} | {
    "Types", "Default", "Override", "Relationships", "Relationship", "Extension", "ContentType", "PartName", "Target", "TargetMode",
    "delText", "instrText", _W[1:-1], _M[1:-1], "http://schemas.openxmlformats.org/package/2006/content-types",
    "http://schemas.openxmlformats.org/package/2006/relationships"})
_REVISION = re.compile(r"rsid\w*|paraId|textId")
_FIELD = re.compile(r"\x13\s*(?:INCLUDE|DDE|LINK|IMPORT|DATABASE|RD|MACROBUTTON|EMBED|CONTROL|ASK|FILLIN)", re.IGNORECASE)


def _extra(data, start, stop):
    while start < stop:
        if start + EXTRA.size > stop:
            raise Indeterminate("DOCUMENT_MALFORMED")
        identifier, length = EXTRA.unpack_from(data, start)
        content = data[start + EXTRA.size:start + EXTRA.size + length]
        start += EXTRA.size + length
        if start > stop:
            raise Indeterminate("DOCUMENT_MALFORMED")
        if identifier not in zip_inspect.SAFE_EXTRA and not (identifier == _GROWTH and not any(content[4:])):
            raise Indeterminate("DOCUMENT_UNSUPPORTED")


def members(data):
    """The entries of the package. They must fill the file without a gap, so no byte is left unexplained."""
    end = zip_inspect.end_record(data)
    if end is None or end[1][-1]:
        raise Indeterminate("DOCUMENT_MALFORMED")
    stop_directory, (_, disk, start_disk, disk_count, count, length, offset, _) = end
    if disk or start_disk or disk_count != count or offset + length != stop_directory:
        raise Indeterminate("DOCUMENT_MALFORMED")
    if count > MAX_PARTS:
        raise Indeterminate("DOCUMENT_EXHAUSTED")
    found, spans, names, position, expanded = [], [], set(), offset, 0
    for index in range(count):
        if position + CENTRAL.size > stop_directory:
            raise Indeterminate("DOCUMENT_MALFORMED")
        (magic, _, _, flags, method, _, _, checksum, compressed, size, name_size, extra_size, comment_size, entry_disk, _, attrs,
         local_start) = CENTRAL.unpack_from(data, position)
        name_start = position + CENTRAL.size
        extra_start = name_start + name_size
        position = extra_start + extra_size + comment_size
        if magic != ZIP_MAGICS[1] or position > stop_directory or entry_disk or local_start + LOCAL.size > offset:
            raise Indeterminate("DOCUMENT_MALFORMED")
        if flags & 0x41:
            raise Indeterminate("DOCUMENT_ENCRYPTED")
        if method not in (0, 8) or flags & ~0x80E or comment_size:
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        _extra(data, extra_start, extra_start + extra_size)
        raw_name = data[name_start:extra_start]
        name = zip_inspect.checked_name(raw_name, flags, attrs, allow_nested=True)
        expanded += size
        if size > MAX_PART or expanded > MAX_EXPANDED or size > max(compressed, 1) * MAX_RATIO:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        # An empty directory entry may still be marked as compressed, which takes two bytes.
        if name.casefold() in names or (method == 0 and size != compressed) or (name.endswith("/") and (size or compressed > 2)):
            raise Indeterminate("DOCUMENT_MALFORMED")
        names.add(name.casefold())
        (local_magic, _, local_flags, local_method, _, _, local_crc, local_compressed, local_size, local_name_size,
         local_extra_size) = LOCAL.unpack_from(data, local_start)
        header = local_start + LOCAL.size
        start = header + local_name_size + local_extra_size
        stop = after = start + compressed
        sizes = (checksum, compressed, size)
        stated = (local_crc, local_compressed, local_size)
        if stop > offset or (local_magic, local_flags, local_method, data[header:header + local_name_size]) != (
                ZIP_MAGICS[0], flags, method, raw_name):
            raise Indeterminate("DOCUMENT_MALFORMED")
        _extra(data, header + local_name_size, start)
        if flags & 0x8:  # written to a stream: the sizes follow the content
            record = b"".join(value.to_bytes(4, "little") for value in sizes)
            after += 4 if data[stop:stop + 4] == ZIP_MAGICS[3] else 0
            if data[after:after + 12] != record or stated not in ((0, 0, 0), sizes):
                raise Indeterminate("DOCUMENT_MALFORMED")
            after += 12
        elif stated != sizes:
            raise Indeterminate("DOCUMENT_MALFORMED")
        spans.append((local_start, after))
        found.append(Member(index, name, method, checksum, size, start, stop))
    previous = 0
    for start, stop in sorted(spans):
        if start != previous:
            raise Indeterminate("DOCUMENT_MALFORMED")
        previous = stop
    if position != stop_directory or previous != offset:
        raise Indeterminate("DOCUMENT_MALFORMED")
    return found


class _Reader:
    def __init__(self, append):
        self.append = append
        self.body, self.more, self.values = bytearray(), bytearray(), {}

    def value(self, text):
        text = " ".join(text.split())
        if text:
            self.values.setdefault(text)

    def name(self, text):
        if len(text) > 3 and text not in _NAMES:
            self.value(text)

    def attributes(self, element):
        self.name(element.tag.rpartition("}")[2])
        for key, value in element.attrib.items():
            name = key.rpartition("}")[2]
            self.name(name)
            if not (_REVISION.fullmatch(name) and re.fullmatch(r"[0-9A-Fa-f]{8}", value)):
                self.value(value)

    def dump(self, root):
        for element in root.iter():
            self.attributes(element)
            self.value(element.text or "")
            self.value(element.tail or "")

    def story(self, root, output):
        """Text of a document, header, footer, note or comment part in reading order."""
        fields = []

        def visit(element, depth):
            if depth > MAX_DEPTH:
                raise Indeterminate("DOCUMENT_EXHAUSTED")
            tag = element.tag
            self.attributes(element)
            if tag in (_W + "t", _W + "delText", _M + "t"):
                if len(element):
                    raise Indeterminate("DOCUMENT_UNSUPPORTED")
                self.append(output, element.text or "")
                return
            if tag in (_W + "instrText", _W + "delInstrText"):
                fields.append(element.text or "")
                return
            if (element.text or "").strip():
                raise Indeterminate("DOCUMENT_UNSUPPORTED")
            if tag == _W + "sym":
                code = int(element.get(_W + "char", "0"), 16)
                self.append(output, chr(code - 0xF000 if 0xF020 <= code <= 0xF0FF else code) if 32 <= code < 0xD800 or code >= 0xE000 else " ")
            elif tag in _BREAKS:
                self.append(output, _BREAKS[tag])
            elif tag in _MARKS or (tag.startswith((_W, _M)) and tag.endswith("Pr")):
                if tag == _W + "fldChar" and element.get(_W + "fldCharType") == "begin":
                    fields.append("\x13")
                for child in element.iter():
                    if child is not element:
                        self.attributes(child)
                        if (child.text or "").strip() or (child.tail or "").strip() or child.tag.rpartition("}")[2] in (
                                "drawing", "pict", "object", "AlternateContent"):
                            raise Indeterminate("DOCUMENT_UNSUPPORTED")
                return
            elif tag in _CONTAINERS or tag.startswith(_M):
                if tag == _W + "fldSimple":
                    fields.append("\x13" + element.get(_W + "instr", ""))
                for child in element:
                    if (child.tail or "").strip():
                        raise Indeterminate("DOCUMENT_UNSUPPORTED")
                    visit(child, depth + 1)
                if tag == _W + "p":
                    self.append(output, "\n")
                return
            else:
                raise Indeterminate("DOCUMENT_UNSUPPORTED")
            if len(element):
                raise Indeterminate("DOCUMENT_UNSUPPORTED")

        visit(root, 0)
        instructions = "".join(fields)
        if _FIELD.search(instructions):
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        self.value(instructions.replace("\x13", " "))

    def relationships(self, root):
        self.dump(root)
        for element in root:
            kind = element.get("Type", "").rpartition("/")[2]
            external = element.get("TargetMode", "Internal") != "Internal"
            if kind not in _LINKED or external != (kind == "hyperlink" and external):
                raise Indeterminate("DOCUMENT_UNSUPPORTED")  # linked or embedded content


def _parse(raw, reader):
    from defusedxml import ElementTree
    from defusedxml.common import DefusedXmlException

    try:
        text = raw.decode("utf-8-sig")
        # Refuse every declaration except the XML processing instruction: no DTD, entity, comment or CDATA section.
        if "<!" in text or "<?" in re.sub(r"\A\s*<\?xml\s[^<>]*\?>", "", text):
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        declaration = re.match(r"\s*<\?xml\s[^<>]*\?>", text)
        if declaration is not None:
            for quoted in re.findall(r"""encoding\s*=\s*("[^"]*"|'[^']*')""", declaration[0]):
                reader.name(quoted[1:-1])
        for prefix, quoted in re.findall(r"""xmlns(?::([\w.-]+))?\s*=\s*("[^"]*"|'[^']*')""", text):
            reader.name(prefix)
            reader.name(quoted[1:-1])
        return ElementTree.fromstring(text, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        raise Indeterminate("DOCUMENT_UNSUPPORTED") from None
    except (ElementTree.ParseError, UnicodeError, ValueError):
        raise Indeterminate("DOCUMENT_MALFORMED") from None


def _known(name, types):
    if name in ("[Content_Types].xml", "word/document.xml", "docProps/thumbnail.jpeg") or _RELS.fullmatch(name):
        return True
    return bool(_STORY.fullmatch(name) or _DUMP.fullmatch(name)) and "macro" not in types and "vba" not in types


def extract_docx(data, append):
    """Return the body text and the additional text of the package."""
    try:
        import defusedxml  # noqa: F401 - the isolated worker image provides it
    except ImportError:
        raise Indeterminate("DOCUMENT_UNAVAILABLE") from None
    try:
        everything = members(data)
        found = {member.name: member for member in everything if not member.name.endswith("/")}
        folders = [member for member in everything if member.name.endswith("/")]
        for member in folders:
            zip_inspect.member_payload(data, member)
        if "[Content_Types].xml" not in found or "word/document.xml" not in found:
            raise Indeterminate("DOCUMENT_MALFORMED")
        if any(not _known(name, "") for name in found):
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        parts = {name: bytes(zip_inspect.member_payload(data, member)) for name, member in found.items()}
    except zlib.error:
        raise Indeterminate("DOCUMENT_MALFORMED") from None
    except Indeterminate as error:
        raise Indeterminate(error.code if error.code.startswith("DOCUMENT") else "DOCUMENT_MALFORMED") from None
    reader = _Reader(append)
    for member in folders:
        reader.name(member.name)
    for name in found:
        # The part that a relationship part belongs to. A name that belongs to none is reported.
        owner = name.replace("_rels/", "").removesuffix(".rels")
        if _RELS.fullmatch(name) and name != "_rels/.rels" and owner not in found:
            reader.name(owner.rpartition("/")[2])
    preview = parts.pop("docProps/thumbnail.jpeg", None)
    if preview is not None and sha256(preview).hexdigest() != _EMPTY_PREVIEW:
        raise Indeterminate("DOCUMENT_UNSUPPORTED")
    types = _parse(parts.pop("[Content_Types].xml"), reader)
    reader.dump(types)
    for element in types:
        declared = element.get("ContentType", "").casefold()
        if "macro" in declared or "vba" in declared or (
                element.get("PartName") == "/word/document.xml" and not declared.endswith("wordprocessingml.document.main+xml")):
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
    for name in sorted(parts, key=lambda name: (name != "word/document.xml", not _STORY.fullmatch(name), name)):
        root = _parse(parts[name], reader)
        if name == "word/document.xml":
            if root.tag != _W + "document" or [child.tag for child in root if child.tag != _W + "background"] != [_W + "body"]:
                raise Indeterminate("DOCUMENT_UNSUPPORTED")
            reader.attributes(root)
            for child in root:
                if (child.tail or "").strip():
                    raise Indeterminate("DOCUMENT_UNSUPPORTED")
                if child.tag == _W + "background":
                    if len(child) or (child.text or "").strip():
                        raise Indeterminate("DOCUMENT_UNSUPPORTED")
                    reader.attributes(child)
                else:
                    reader.story(child, reader.body)
            if (root.text or "").strip():
                raise Indeterminate("DOCUMENT_UNSUPPORTED")
        elif _STORY.fullmatch(name):
            reader.story(root, reader.more)
        elif _RELS.fullmatch(name):
            reader.relationships(root)
        else:
            reader.dump(root)
    for value in reader.values:
        append(reader.more, value + "\n")
    return bytes(reader.body), bytes(reader.more)
