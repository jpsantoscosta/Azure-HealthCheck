"""Opens a company's Word file and takes out everything a new report must not carry over.

The company often gives an old client report. The new file is built from an empty package, and
only parts of a known kind that the kept content uses are copied into it. A kind of part that
this module does not know can therefore never slip through.
"""
import io
import posixpath
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from lxml import etree

from .model import InputError

_OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PACKAGE = "http://schemas.openxmlformats.org/package/2006"
_PACKAGE_TYPE = "application/vnd.openxmlformats-package"
_WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml"
_NS = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "r": _OFFICE,
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "pic": "http://schemas.openxmlformats.org/drawingml/2006/picture",
    "m": "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
    "v": "urn:schemas-microsoft-com:vml",
    "o": "urn:schemas-microsoft-com:office:office",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
}


def q(name: str) -> str:
    prefix, local = name.split(":")
    return f"{{{_NS[prefix]}}}{local}"


W = f'xmlns:w="{_NS["w"]}"'
P, R, T, PPR, RPR = q("w:p"), q("w:r"), q("w:t"), q("w:pPr"), q("w:rPr")
TBL, TR, TC, SECTPR, VAL = q("w:tbl"), q("w:tr"), q("w:tc"), q("w:sectPr"), q("w:val")
TEXT = (T, q("m:t"))
BOX = q("w:txbxContent")
MARKER = re.compile(r"\{\{\s*report\s*\}\}", re.I)

# Attributes that hold text a reader or a screen reader sees.
TEXT_ATTRIBUTES = ("string", "descr", "title", "alt")

_FIX = "Correct the template, or give another Word file in the brand file (field template)."


def local(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def find(element, path: str):
    """find() with short names, for example "w:pPr/w:sectPr"."""
    return element.find("/".join(q(name) for name in path.split("/")))


def number(value, default: int = 0) -> int:
    """A measure in twentieths of a point. Word writes whole numbers, other programs may add a unit."""
    match = re.fullmatch(r"\s*(-?[\d.]+)\s*(mm|cm|in|pt|pc|pi)?\s*", value or "")
    if not match:
        return default
    unit = {"mm": 1440 / 25.4, "cm": 1440 / 2.54, "in": 1440, "pt": 20, "pc": 240, "pi": 240}.get(match[2], 1)
    return int(float(match[1]) * unit)


def is_true(value: str) -> bool:
    return value not in ("0", "false", "off")


def is_on(element) -> bool:
    return element is not None and is_true(element.get(VAL, "1"))


def own_nodes(paragraph) -> list:
    """The nodes that make up the text of a paragraph, without the text boxes that hang on it."""
    kinds = (*TEXT, q("w:tab"), q("w:br"), q("w:cr"), q("w:noBreakHyphen"), q("w:ptab"))
    return [n for n in paragraph.iter(*kinds)
            if local(n.getparent()) != "tabs" and next(n.iterancestors(P)) is paragraph]


def node_text(node) -> str:
    if node.tag in TEXT:
        return node.text or ""
    return {"tab": "\t", "ptab": "\t", "noBreakHyphen": "-"}.get(local(node), "\n")


def paragraph_text(paragraph) -> str:
    return "".join(map(node_text, own_nodes(paragraph)))


# ---------- the package

@dataclass
class Rel:
    kind: str  # last word of the relationship type, for example "image"
    type: str
    target: str  # a part name, or an address when external
    external: bool


@dataclass(eq=False)
class Part:
    name: str
    content_type: str
    root: object = None  # XML parts
    data: bytes = b""  # all other parts
    rels: dict = field(default_factory=dict)

    def add_rel(self, kind: str, target: str) -> str:
        rid = next(f"rId{n}" for n in range(1, len(self.rels) + 2) if f"rId{n}" not in self.rels)
        self.rels[rid] = Rel(kind, f"{_OFFICE}/{kind}", target, False)
        return rid


def parse(data: bytes):
    parser = etree.XMLParser(remove_blank_text=True, remove_comments=True, remove_pis=True, resolve_entities=False,
                             no_network=True, huge_tree=True)
    root = etree.fromstring(data, parser)
    if root.getroottree().docinfo.doctype:
        raise etree.XMLSyntaxError("document type", None, 0, 0)
    return root


class Package:
    """A Word file as parts that are read when they are asked for."""

    def __init__(self, path: Path):
        self.path = path
        try:
            data = path.read_bytes()
        except OSError as e:
            raise self.error(f"the file cannot be read ({e.strerror}). If it is open in Word, close it.") from e
        self._refuse_other_files(data)
        self.parts: dict[str, Part] = {}
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                self._names = {"/" + i.filename.replace("\\", "/").lstrip("/").lower(): z.read(i)
                               for i in z.infolist() if not i.is_dir()}
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError) as e:
            raise self.damaged("the file is cut off or was changed") from e
        if "/[content_types].xml" not in self._names:
            raise self.error("this is not a Word file.")
        self._defaults, self._overrides = {}, {}
        for e in self._xml("/[Content_Types].xml"):
            if local(e) == "Default":
                self._defaults[e.get("Extension", "").lower()] = e.get("ContentType", "")
            else:
                self._overrides[unquote(e.get("PartName", "")).lower()] = e.get("ContentType", "")
        self.document = self._main()

    def error(self, text: str) -> InputError:
        return InputError(f"{self.path}: {text} {_FIX}")

    def damaged(self, what: str) -> InputError:
        return self.error(f"the file is damaged: {what}. Open it in Word, save it under a new name and use that file.")

    def _refuse_other_files(self, data: bytes) -> None:
        if data.startswith(b"\xd0\xcf\x11\xe0"):  # the container of old Office files and of encrypted ones
            if "EncryptedPackage".encode("utf-16-le") in data:
                raise self.error("the file is protected with a password. Open it in Word, remove the password "
                                 "(File, Info, Protect Document) and save it.")
            if "WordDocument".encode("utf-16-le") in data:
                raise self.error("this is an old Word file (.doc). Open it in Word and save it as a Word "
                                 "Document (.docx).")
        if not data.startswith(b"PK"):
            raise self.error("this is not a Word file.")

    def _main(self) -> Part:
        rels = self._rels("/")
        if any("purl.oclc.org" in r.type for r in rels.values()):
            raise self.error("the file was saved as Strict Open XML Document. Open it in Word and save it as "
                             "Word Document (.docx).")
        name = next((r.target for r in rels.values() if r.kind == "officeDocument" and not r.external), None)
        kind = self.type_of(name) if name else ""
        if "macroenabled" in kind.lower() or any("vbaproject" in t.lower() for t in
                                                 (*self._defaults.values(), *self._overrides.values())):
            raise self.error("the file holds macros. Open it in Word and save it as Word Document (.docx).")
        if name and name.lower() not in self._names:
            raise self.damaged(f"{name} is missing")
        if kind not in (f"{_WORD}.document.main+xml", f"{_WORD}.template.main+xml"):
            raise self.error("this is not a Word file.")
        part = self.part(name)
        if part.root.tag != q("w:document") or find(part.root, "w:body") is None:
            raise self.damaged("it has no text body")
        part.content_type = f"{_WORD}.document.main+xml"  # a template becomes a document
        return part

    def _xml(self, name: str):
        try:
            return parse(self._names[name.lower()])
        except KeyError as e:
            raise self.damaged(f"{name} is missing") from e
        except (etree.XMLSyntaxError, ValueError) as e:
            raise self.damaged(f"{name} cannot be read") from e

    def _rels(self, name: str) -> dict:
        folder, file = posixpath.split(name)
        rels_name = posixpath.join(folder, "_rels", f"{file}.rels")
        if rels_name.lower() not in self._names:
            return {}
        found = {}
        for e in self._xml(rels_name):
            kind, target = e.get("Type", "").rsplit("/", 1)[-1], e.get("Target", "")
            external = e.get("TargetMode") == "External" or kind == "hyperlink"
            if not external:
                target = posixpath.normpath(posixpath.join(folder, unquote(target.replace("\\", "/"))))
            found[e.get("Id")] = Rel(kind, e.get("Type", ""), target, external)
        return found

    def type_of(self, name: str) -> str:
        return self._overrides.get(name.lower()) or self._defaults.get(name.rsplit(".", 1)[-1].lower(), "")

    def part(self, name: str) -> Part:
        key = name.lower()
        if key not in self.parts:
            if key not in self._names:
                raise self.damaged(f"{name} is missing")
            kind = self.type_of(name)
            if not kind:
                raise self.damaged(f"{name} has no content type")
            part = Part(name, kind, rels=self._rels(name))
            if kind.endswith("xml"):
                part.root = self._xml(name)
            else:
                part.data = self._names[key]
            self.parts[key] = part
        return self.parts[key]

    def related(self, part: Part, kind: str) -> Part | None:
        """The part of this kind that belongs to the whole of `part`, such as its styles."""
        name = next((r.target for r in part.rels.values() if r.kind == kind and not r.external), None)
        return self.part(name) if name else None

    def need(self, kind: str) -> Part:
        """The document's styles, numbering or settings, made when the file has none."""
        part = self.related(self.document, kind)
        if part is None:
            part = Part(f"/word/{kind}.xml", f"{_WORD}.{kind}+xml", etree.fromstring(f"<w:{kind} {W}/>"))
            self.parts[part.name.lower()] = part
            self.document.add_rel(kind, part.name)
        return part

    def save(self) -> bytes:
        """A new file with the document and what it still leads to. Parts get plain names,
        because some programs name a picture after the file it came from."""
        order, names, counts = [self.document], {self.document: "/word/document.xml"}, {}
        for part in order:
            for rel in part.rels.values():
                target = None if rel.external else self.part(rel.target)
                if target is None or target in names:
                    continue
                if rel.kind in ("styles", "numbering", "settings", "fontTable", "footnotes", "endnotes"):
                    names[target] = f"/word/{rel.kind}.xml"
                else:
                    counts[rel.kind] = counts.get(rel.kind, 0) + 1
                    folder = {"image": "media/", "theme": "theme/", "font": "fonts/", "chart": "charts/"}.get(rel.kind, "")
                    extension = re.sub(r"\W", "", target.name.rsplit(".", 1)[-1].lower())
                    names[target] = f"/word/{folder}{rel.kind}{counts[rel.kind]}.{extension}"
                order.append(target)
        space = f"{_PACKAGE}/content-types"
        types = etree.Element(f"{{{space}}}Types", nsmap={None: space})
        etree.SubElement(types, f"{{{space}}}Default", Extension="rels", ContentType=f"{_PACKAGE_TYPE}.relationships+xml")
        # Empty properties: without this part, python-docx would add its own name as the author.
        core = "/docProps/core.xml"
        out = {core: f'<cp:coreProperties xmlns:cp="{_PACKAGE}/metadata/core-properties"/>'.encode()}
        etree.SubElement(types, f"{{{space}}}Override", PartName=core,
                         ContentType=f"{_PACKAGE_TYPE}.core-properties+xml")
        out["/_rels/.rels"] = _rels_xml({
            "rId1": Rel("", f"{_OFFICE}/officeDocument", names[self.document], False),
            "rId2": Rel("", f"{_PACKAGE}/relationships/metadata/core-properties", core, False)})
        for part in order:
            name = names[part]
            etree.SubElement(types, f"{{{space}}}Override", PartName=name, ContentType=part.content_type)
            out[name] = part.data if part.root is None else _xml_bytes(part.root)
            if part.rels:
                folder, file = posixpath.split(name)
                out[f"{folder}/_rels/{file}.rels"] = _rels_xml(
                    {i: r if r.external else Rel(r.kind, r.type, names[self.part(r.target)], False)
                     for i, r in part.rels.items()})
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", _xml_bytes(types))
            for name, content in out.items():
                z.writestr(name.lstrip("/"), content)
        return data.getvalue()


def _xml_bytes(root) -> bytes:
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def _rels_xml(rels: dict) -> bytes:
    space = f"{_PACKAGE}/relationships"
    root = etree.Element(f"{{{space}}}Relationships", nsmap={None: space})
    for rid, rel in rels.items():
        e = etree.SubElement(root, f"{{{space}}}Relationship", Id=rid, Type=rel.type, Target=rel.target)
        if rel.external:
            e.set("TargetMode", "External")
    return _xml_bytes(root)


# ---------- text as Word would show it: changes accepted, controls and comments gone

def _names_of(text: str) -> set:
    return {q(name if ":" in name else f"w:{name}") for name in text.split()}


_REMOVE = _names_of(
    "rPrChange pPrChange sectPrChange tblPrChange tblPrExChange tblGridChange trPrChange tcPrChange "
    "numberingChange cellMerge cellIns moveFromRangeStart moveFromRangeEnd moveToRangeStart moveToRangeEnd "
    "customXmlInsRangeStart customXmlInsRangeEnd customXmlDelRangeStart customXmlDelRangeEnd "
    "customXmlMoveFromRangeStart customXmlMoveFromRangeEnd customXmlMoveToRangeStart customXmlMoveToRangeEnd "
    "commentRangeStart commentRangeEnd commentReference annotationRef permStart permEnd proofErr "
    "lastRenderedPageBreak divId printerSettings rsid smartTagPr customXmlPr sdtPr sdtEndPr")
_UNWRAP = _names_of("ins moveTo sdt sdtContent customXml smartTag")
_REVISION_IDS = re.compile(rf"\{{({re.escape(_NS['w'])}\}}rsid\w*|{re.escape(_NS['w14'])}\}}(paraId|textId))$")


def _unwrap(element) -> None:
    for child in list(element):
        element.addprevious(child)
    element.getparent().remove(element)


def _drop(node) -> None:
    """Removes a node, and its run when nothing else is left in it."""
    run = node.getparent()
    if run is None:
        return
    run.remove(node)
    if run.tag == R and run.getparent() is not None and all(c.tag == RPR for c in run):
        run.getparent().remove(run)


def settle(root) -> None:
    """Accepts tracked changes and takes away comments, content controls and revision IDs."""
    for e in list(root.iter(q("mc:AlternateContent"))):
        # The other branches are older copies of the same shape, with the same text in them.
        first = e.find(q("mc:Choice"))
        for other in list(e) if first is not None else ():
            if other is not first:
                e.remove(other)
    for e in list(root.iter(*_REMOVE)):
        _drop(e)
    for e in list(root.iter(*_UNWRAP)):
        _unwrap(e)
    for e in list(root.iter(q("w:cellDel"), q("w:del"))):
        if e.tag == q("w:cellDel") or local(e.getparent()) == "trPr":
            gone = next(e.iterancestors(TC if e.tag == q("w:cellDel") else TR), None)
            while gone is not None and gone.getparent() is not None:
                parent = gone.getparent()
                parent.remove(gone)
                empty = {TR: TC, TBL: TR}.get(parent.tag)
                gone = parent if empty and parent.find(empty) is None else None
    joined = [p for p in root.iter(P) if any(find(p, f"w:pPr/w:rPr/{m}") is not None for m in ("w:del", "w:moveFrom"))]
    for e in list(root.iter(q("w:del"), q("w:moveFrom"))):
        _drop(e)
    for p in joined:
        _join_with_next(p)
    for e in root.iter():
        for name in [k for k in e.attrib if _REVISION_IDS.match(k)]:
            del e.attrib[name]


def _join_with_next(p) -> None:
    """The end of this paragraph was deleted, so its text runs on into the next one."""
    if find(p, "w:pPr/w:sectPr") is not None or p.getnext() is None:
        return
    after, content = p.getnext(), [c for c in p if c.tag != PPR]
    if after.tag == P:
        start = 0 if after.find(PPR) is None else 1
        after[start:start] = content
        p.getparent().remove(p)
    elif not content:
        p.getparent().remove(p)


# ---------- fields

# Fields that Word works out from the new report. All others become their plain result, because
# what they read (properties, variables, a data source) is gone from the file.
_LIVE = {"PAGE", "NUMPAGES", "SECTION", "SECTIONPAGES", "DATE", "TIME", "STYLEREF", "SEQ", "REF", "PAGEREF", "NOTEREF",
         "HYPERLINK", "TOC", "IF", "=", "SYMBOL", "EQ", "ADVANCE", "LISTNUM", "AUTONUM", "AUTONUMLGL", "AUTONUMOUT"}
_COUNTERS = {"PAGE", "NUMPAGES", "SECTION", "SECTIONPAGES", "DATE", "TIME"}
_OUTSIDE = {"INCLUDEPICTURE", "INCLUDETEXT", "INCLUDE", "IMPORT", "LINK", "DDE", "DDEAUTO", "DATABASE", "RD"}


@dataclass
class _Field:
    head: list = field(default_factory=list)  # from the start mark up to the separator
    result: list = field(default_factory=list)
    code: str = ""
    separated: bool = False
    simple: object = None  # the w:fldSimple element, for the short form
    end: object = None

    @property
    def word(self) -> str:
        match = re.match(r"\s*(=|\w+)", self.code)
        return match[1].upper() if match else ""

    def refers_to(self) -> str:
        match = re.match(r'\s*\w+\s+"?([^\s"\\]+)', self.code)
        return match[1] if match else ""

    def make_plain(self) -> None:
        if self.simple is not None:
            _unwrap(self.simple)
        else:
            for node in (*self.head, self.end):
                _drop(node)

    def clear_result(self) -> None:
        for node in list(self.simple) if self.simple is not None else self.result:
            _drop(node)


def _fields(root) -> list:
    done, open_ = [], []
    for run in root.iter(R):
        for node in list(run):
            kind = node.get(q("w:fldCharType")) if node.tag == q("w:fldChar") else None
            if kind == "begin":
                open_.append(_Field())
            elif kind == "end" and open_:
                open_[-1].end = node
                done.append(open_.pop())
            elif node.tag == q("w:instrText") and open_:
                open_[-1].code += node.text or ""
            for f in open_:
                (f.result if f.separated else f.head).append(node)
            if kind == "separate" and open_ and not open_[-1].separated:
                open_[-1].separated = True
    done += [_Field(code=e.get(q("w:instr"), ""), simple=e) for e in root.iter(q("w:fldSimple"))]
    return done


# ---------- pictures

def _clean_picture(part: Part) -> None:
    """Takes out what a picture file says about itself, such as its author and where it was saved."""
    if part.root is not None:
        svg = "{http://www.w3.org/2000/svg}"
        for e in list(part.root.iter()):
            if e.getparent() is not None and (not e.tag.startswith(svg) or local(e) in ("metadata", "title", "desc", "script")):
                e.getparent().remove(e)
                continue
            for name, value in list(e.attrib.items()):
                outside = local_name(name) == "href" and not value.startswith(("#", "data:"))
                if outside or (name.startswith("{") and local_name(name) not in ("href", "space")):
                    del e.attrib[name]
    else:
        part.data = clean_picture_bytes(part.data)


def local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def clean_picture_bytes(data: bytes) -> bytes:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        out, at = [data[:8]], 8
        while at + 12 <= len(data):
            end = at + 12 + int.from_bytes(data[at:at + 4], "big")
            if data[at + 4:at + 8] not in (b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"):
                out.append(data[at:end])
            if data[at + 4:at + 8] == b"IEND":
                break
            at = end
        return b"".join(out)
    if data.startswith(b"\xff\xd8"):
        out, at = [data[:2]], 2
        while at + 4 <= len(data) and data[at] == 0xFF and data[at + 1] != 0xDA:
            end = at + 2 + int.from_bytes(data[at + 2:at + 4], "big")
            marker, body = data[at + 1], data[at + 4:end]
            note = marker == 0xFE or 0xE0 <= marker <= 0xEF
            if not note or marker == 0xEE or body.startswith((b"JFIF\0", b"ICC_PROFILE\0")):
                out.append(data[at:end])
            at = end
        return b"".join(out) + data[at:]
    return data


# ---------- cleaning

# Kinds that a part uses without naming them in its text.
_IMPLICIT = {"styles", "numbering", "settings", "fontTable", "theme", "footnotes", "endnotes",
             "chartStyle", "chartColorStyle", "themeOverride"}
_REFERENCED = {"header", "footer", "image", "hyperlink", "font", "chart", "chartEx", "chartUserShapes",
               "diagramData", "diagramLayout", "diagramQuickStyle", "diagramColors", "diagramDrawing"}
_SETTINGS = _names_of(
    "embedTrueTypeFonts embedSystemFonts saveSubsetFonts mirrorMargins alignBordersAndEdges "
    "bordersDoNotSurroundHeader bordersDoNotSurroundFooter gutterAtTop defaultTabStop autoHyphenation "
    "consecutiveHyphenLimit hyphenationZone doNotHyphenateCaps defaultTableStyle evenAndOddHeaders "
    "bookFoldRevPrinting bookFoldPrinting bookFoldPrintingSheets characterSpacingControl printTwoOnOne "
    "strictFirstAndLastChars noLineBreaksAfter noLineBreaksBefore footnotePr endnotePr compat themeFontLang "
    "clrSchemeMapping decimalSymbol listSeparator displayBackgroundShape noPunctuationKerning m:mathPr")
_SHAPE_SETTINGS = {"svgBlip", "useLocalDpi", "decorative", "hiddenFill", "hiddenLine", "hiddenEffects", "dataModelExt"}
_NOTES = {"footnotes": "footnote", "endnotes": "endnote"}


@dataclass
class Cleaned:
    package: Package
    at: object  # the element that the report goes in front of
    section: object  # the page setup at that place
    has_marker: bool


def clean(path: Path) -> Cleaned:
    package = Package(Path(path))
    document, body = package.document, find(package.document.root, "w:body")
    stories = [document] + [package.part(r.target) for r in document.rels.values()
                            if r.kind in ("header", "footer", *_NOTES) and not r.external]
    for part in dict.fromkeys(stories):
        settle(part.root)
    if not len(body) or body[-1].tag != SECTPR:
        etree.SubElement(body, SECTPR)
    marker = _find_marker(package, body, stories)
    settings = package.need("settings")
    sections = _sections(body, is_on(find(settings.root, "w:evenAndOddHeaders")))
    if marker is None:
        section = _main_section(sections)
        body.clear()
        body.append(section)
        at = section
    else:
        at = _place_of_report(marker)
        section = next(s.setup for s in sections if at in s.blocks)
    _set_defaults(section)
    _clean_kept(package, settings)
    return Cleaned(package, at, section, marker is not None)


def _find_marker(package: Package, body, stories: list):
    found = [(part, p) for part in dict.fromkeys(stories) for p in part.root.iter(P)
             if MARKER.search(paragraph_text(p))]
    if not found:
        return None
    where = "Put {{report}} once, on a line of its own in the text of the document: not in a table, a text box, a " \
            "header, a footer or a note."
    if len(found) > 1:
        raise package.error(f"{{{{report}}}} is there {len(found)} times. {where}")
    p = found[0][1]
    if p.getparent() is not body:
        raise package.error(f"{{{{report}}}} is in the wrong place. {where}")
    if not MARKER.fullmatch(paragraph_text(p).strip()):
        raise package.error(f"{{{{report}}}} has other text beside it. {where}")
    return p


@dataclass
class _Section:
    blocks: list
    setup: object  # the w:sectPr element
    shown: list = field(default_factory=list)  # references to the headers and footers its pages show


_HEADERS = (q("w:headerReference"), q("w:footerReference"))


def _sections(body, even: bool) -> list:
    """The sections of the text. A section takes a header it does not have from the section before
    it. Headers and footers that no page shows are dropped."""
    found, blocks = [], []
    for e in body:
        if e.tag == SECTPR:
            found.append(_Section(blocks, e))
            break
        blocks.append(e)
        setup = find(e, "w:pPr/w:sectPr") if e.tag == P else None
        if setup is not None:
            found.append(_Section(blocks, setup))
            blocks = []
    current = {}
    for s in found:
        current.update({(e.tag, e.get(q("w:type"), "default")): e for e in s.setup.iterchildren(*_HEADERS)})
        kinds = {"default", *(["even"] if even else []), *(["first"] if is_on(find(s.setup, "w:titlePg")) else [])}
        s.shown = [e for (_, kind), e in current.items() if kind in kinds]
    shown = {e for s in found for e in s.shown}
    for s in found:
        for e in list(s.setup.iterchildren(*_HEADERS)):
            if e not in shown:
                s.setup.remove(e)
    return found


def _main_section(sections: list):
    """The page setup of the section with the most text. The last one is often a landscape
    appendix, and the first one a cover."""
    def size(s: _Section):
        return sum(len(t.text or "") for b in s.blocks for t in b.iter(*TEXT)), len(s.shown)

    main = max(sections, key=size)
    for name in (*_HEADERS, *_names_of("type footnotePr endnotePr formProt")):
        for e in list(main.setup.iterchildren(name)):
            main.setup.remove(e)
    main.setup[0:0] = main.shown
    pages = find(main.setup, "w:pgNumType")
    if pages is not None:
        pages.attrib.pop(q("w:start"), None)  # the new report counts from its own first page
    return main.setup


def _set_defaults(setup) -> None:
    """Writes out the page size and margins that Word uses when a section does not say."""
    for name, values in (("w:pgMar", {"top": 1440, "right": 1440, "bottom": 1440, "left": 1440, "header": 720,
                                      "footer": 720, "gutter": 0}), ("w:pgSz", {"w": 12240, "h": 15840})):
        if find(setup, name) is None:
            e = etree.Element(q(name))
            for key, value in values.items():
                e.set(q(f"w:{key}"), str(value))
            before = {*_HEADERS, *_names_of("footnotePr endnotePr type pgSz")}
            setup.insert(sum(c.tag in before for c in setup), e)


_THIN = f'''<w:pPr {W}><w:spacing w:before="0" w:after="0" w:line="20" w:lineRule="exact"/><w:rPr><w:sz w:val="2"/></w:rPr></w:pPr>'''


def _place_of_report(p):
    """Empties the marker's paragraph and leaves it as a thin line after the report. It cannot
    always go: it may end a section or carry a picture. A page break in front of the marker stays
    in front of the report."""
    breaks = []
    for node in own_nodes(p):
        if node.tag in TEXT and (node.text or "").strip():
            break
        if node.tag == q("w:br") and node.get(q("w:type")) in ("page", "column"):
            breaks.append(node)
    if is_on(find(p, "w:pPr/w:pageBreakBefore")):
        breaks.insert(0, etree.fromstring(f'<w:br {W} w:type="page"/>'))
    if breaks:
        for node in breaks:
            _drop(node)
        front = etree.Element(P)
        front.append(etree.fromstring(_THIN))
        etree.SubElement(front, R).extend(breaks)
        p.addprevious(front)
    for node in own_nodes(p):
        if node.tag != q("w:br"):
            _drop(node)
    if next(p.iter(*_names_of("drawing pict object")), None) is None:
        old, thin = p.find(PPR), etree.fromstring(_THIN)
        if old is not None:
            setup = old.find(SECTPR)
            p.remove(old)
            if setup is not None:
                thin.append(setup)
        p.insert(0, thin)
    return p


def _clean_kept(package: Package, settings: Part) -> None:
    document = package.document
    for e in list(settings.root):
        if e.tag not in _SETTINGS:
            settings.root.remove(e)
    styles, numbering = package.need("styles"), package.need("numbering")
    for part in (styles, numbering, settings):
        settle(part.root)
    stories = [document, *_notes(package, settings)]
    stories += dict.fromkeys(package.part(document.rels[e.get(q("r:id"))].target)
                             for e in document.root.iter(*_HEADERS) if e.get(q("r:id")) in document.rels)
    _clean_fields(package, stories)
    _drop_unused_numbering(numbering.root, [*(s.root for s in stories), styles.root])
    kept = [document]
    for part in kept:
        _clean_part(package, part)
        kept += [target for target in dict.fromkeys(package.part(r.target) for r in part.rels.values() if not r.external)
                 if target not in kept]
    _drop_unused_fonts(kept)
    for part in kept:
        if part.root is not None:
            _drop_unused_namespaces(part.root)


def _notes(package: Package, settings: Part) -> list:
    """The footnotes and endnotes parts that the kept text uses, without the notes it does not use."""
    kept = []
    for kind, name in _NOTES.items():
        part, known = package.related(package.document, kind), set()
        used = {e.get(q("w:id")) for e in package.document.root.iter(q(f"w:{name}Reference"))}
        if part is not None and used:
            for note in list(part.root):
                if note.get(q("w:type"), "normal") == "normal" and note.get(q("w:id")) not in used:
                    part.root.remove(note)
            known = {note.get(q("w:id")) for note in part.root}
            kept.append(part)
        else:
            package.document.rels = {i: r for i, r in package.document.rels.items() if r.kind != kind}
        for e in list(settings.root.iter(q(f"w:{name}"))):
            if e.get(q("w:id")) not in known:
                e.getparent().remove(e)
    return kept


def _clean_fields(package: Package, stories: list) -> None:
    """Keeps the fields that still work and turns the others into their result. Drops the
    bookmarks that nothing refers to: their names can hold a client's name."""
    bookmark, hyperlink, anchor = q("w:bookmarkStart"), q("w:hyperlink"), q("w:anchor")
    names = {e.get(q("w:name")) for s in stories for e in s.root.iter(bookmark)}
    asked = set()
    for story in stories:
        for e in list(story.root.iter(q("w:fldData"), q("w:ffData"))):
            e.getparent().remove(e)
        for f in _fields(story.root):
            if f.word in _OUTSIDE:
                raise package.error(f"the field {f.code.strip()} is linked to something outside the file. Open the "
                                    "template in Word, click the field and press Ctrl+Shift+F9 to make it plain.")
            broken = f.word in ("REF", "PAGEREF", "NOTEREF") and f.refers_to() not in names
            if f.word not in _LIVE or broken:
                f.make_plain()
            elif f.word == "STYLEREF" and story is not package.document:
                f.clear_result()  # Word fills it in on every page, and what is stored is the old report's heading
            if f.word in _LIVE and not broken:
                asked |= set(re.findall(r"[^\s\"\\]+", f.code))
        for e in list(story.root.iter(hyperlink)):
            if e.get(q("r:id")):
                continue
            if e.get(anchor) in names:
                asked.add(e.get(anchor))
            else:
                _unwrap(e)
        asked |= {r.target[1:] for r in story.rels.values() if r.external and r.target.startswith("#")}
    for story in stories:
        gone = {e.get(q("w:id")) for e in story.root.iter(bookmark) if e.get(q("w:name")) not in asked}
        for e in list(story.root.iter(bookmark, q("w:bookmarkEnd"))):
            if e.get(q("w:id")) in gone:
                e.getparent().remove(e)


def _drop_unused_numbering(numbering, users: list) -> None:
    used = {e.get(VAL) for root in users for e in root.iter(q("w:numId"))}
    for e in list(numbering.iterchildren(q("w:num"))):
        if e.get(q("w:numId")) not in used:
            numbering.remove(e)
    used = {e.get(VAL) for e in numbering.iterfind(f"{q('w:num')}/{q('w:abstractNumId')}")}
    for e in list(numbering.iterchildren(q("w:abstractNum"))):
        if e.get(q("w:abstractNumId")) not in used:
            numbering.remove(e)
        elif find(e, "w:name") is not None:
            e.remove(find(e, "w:name"))
    used = {e.get(VAL) for e in numbering.iter(q("w:lvlPicBulletId"))}
    for e in list(numbering.iterchildren(q("w:numPicBullet"))):
        if e.get(q("w:numPicBulletId")) not in used:
            numbering.remove(e)


def _drop_unused_fonts(kept: list) -> None:
    table = next((p.root for p in kept if p.root is not None and p.root.tag == q("w:fonts")), None)
    if table is None:
        return
    used = {v.lower() for p in kept if p.root is not None and p.root is not table for e in p.root.iter()
            for k, v in e.attrib.items() if local_name(k) in ("ascii", "hAnsi", "cs", "eastAsia", "font", "typeface")}
    for e in list(table):
        if e.get(q("w:name"), "").lower() not in used and not any(local(c).startswith("embed") for c in e):
            table.remove(e)


def _drop_unused_namespaces(root) -> None:
    keep = set()
    for e in root.iter():
        for name, value in e.attrib.items():
            if local_name(name) in ("Ignorable", "Requires", "ProcessContent", "MustUnderstand"):
                keep |= {v.split(":")[0] for v in value.split()}
    etree.cleanup_namespaces(root, keep_ns_prefixes=list(keep))


def _clean_part(package: Package, part: Part) -> None:
    kind = part.content_type.lower()
    if kind.startswith("image/"):
        _clean_picture(part)
    if part.root is None:
        part.rels = {}
        return
    root = part.root
    _refuse_links(package, part)
    if "chart" in kind:
        _clean_chart(root)
    elif root.tag == q("a:theme"):
        for e in root.iter():
            if local(e) in ("theme", "clrScheme", "fontScheme", "fmtScheme"):
                e.set("name", "Report")
            elif local(e) == "custClr":
                e.attrib.pop("name", None)
    _clean_shapes(root)
    used = _used_ids(part)
    for rel in part.rels.values():
        if rel.kind == "diagramData" and not rel.external:
            used |= {e.get("relId") for e in package.part(rel.target).root.iter() if local(e) == "dataModelExt"}
    for rid, rel in list(part.rels.items()):
        if rid in used and rel.kind not in _REFERENCED | _IMPLICIT:
            raise package.error(f"the pages you keep hold something that the builder cannot check ({rel.kind}). "
                                "Open the template in Word and replace it with a picture or plain text.")
        if rid not in used and (rel.kind not in _IMPLICIT or rel.external):
            del part.rels[rid]


def _used_ids(part: Part) -> set:
    return {v for e in part.root.iter() for k, v in e.attrib.items() if k.startswith(f"{{{_OFFICE}}}") and v}


def _refuse_links(package: Package, part: Part) -> None:
    for rid in sorted(_used_ids(part)):
        rel = part.rels.get(rid)
        if rel is None:
            raise package.damaged(f"{part.name} asks for {rid}, which is not there")
        if rel.external and rel.kind != "hyperlink":
            raise package.error(f"{unquote(rel.target)} is linked, not stored in the file. Open the template in Word and "
                                "put the picture or object itself in, or remove it.")
    for e in part.root.iter(q("v:imagedata"), q("v:fill"), q("v:stroke")):
        if e.get("src") and not e.get(q("r:id")) and not e.get(q("o:relid")):
            raise package.error(f"the picture {e.get('src')} is linked, not stored in the file. Open the template in "
                                "Word and put the picture itself in, or remove it.")


def _clean_chart(root) -> None:
    """A chart keeps what it shows. The workbook behind it can hold far more, so it goes."""
    for e in list(root.iter()):
        if local(e) in ("externalData", "extLst", "printSettings") and e.getparent() is not None:
            e.getparent().remove(e)
        elif local(e) == "f":
            e.text = "Sheet1!$A$1"  # a formula is required, and the old one names the client's sheet


def _clean_shapes(root) -> None:
    for e in list(root.iter(q("a:extLst"))):
        for extension in list(e):
            if not {local(c) for c in extension} & _SHAPE_SETTINGS:
                e.remove(extension)
        if not len(e):
            e.getparent().remove(e)
    # An embedded file stays as the picture that Word shows for it.
    for e in list(root.iter(*_names_of("o:OLEObject o:signatureline control objectEmbed objectLink"))):
        e.getparent().remove(e)
    for e in list(root.iter(q("w:object"))):
        e.tag = q("w:pict")
        e.attrib.clear()
        if not len(e):
            _drop(e)
    # Word names a shape after the file that the picture came from.
    shapes = {}
    for e in root.iter():
        if local(e) in ("docPr", "cNvPr") and "name" in e.attrib:
            e.set("name", f"Object {e.get('id', '1')}")
        if e.tag.startswith(f"{{{_NS['v']}}}"):
            for name in ("o:gfxdata", "o:title", "o:ole", "o:href", "o:althref"):
                e.attrib.pop(q(name), None)
            e.attrib.pop("src", None)
            if e.get("id") and local(e) != "shapetype":
                shapes[e.get("id")] = f"shape{len(shapes) + 1}"
                e.set("id", shapes[e.get("id")])
    for e in root.iter():
        if "mso-next-textbox:#" in e.get("style", ""):
            e.set("style", re.sub(r"(mso-next-textbox:#)([^;]+)", lambda m: m[1] + shapes.get(m[2], m[2]), e.get("style")))


# ---------- what was kept

def kept_text(cleaned: Cleaned) -> list[str]:
    """Every piece of text that comes from the template, each with its place, so that an old
    client name left there is seen."""
    package, document = cleaned.package, cleaned.package.document
    items = _story_text(package, document, "Text before the report", cleaned.at if cleaned.has_marker else None)
    setups = list(document.root.iter(SECTPR))
    done = set()
    for n, setup in enumerate(setups, 1):
        for e in setup.iterchildren(*_HEADERS):
            part = package.part(document.rels[e.get(q("r:id"))].target)
            if part in done:
                continue
            done.add(part)
            label = "Header" if e.tag == _HEADERS[0] else "Footer"
            label += {"first": " of the first page", "even": " of even pages"}.get(e.get(q("w:type")), "")
            items += _story_text(package, part, label + (f", from section {n} on" if len(setups) > 1 else ""))
    for kind, name in _NOTES.items():
        part = package.related(document, kind)
        if part is not None:
            items += _story_text(package, part, name.capitalize())
    numbers = dict.fromkeys(e.get(VAL, "") for e in package.need("numbering").root.iter(q("w:lvlText")))
    items += [f"Numbering: {text}" for text in numbers if re.search(r"[^\W\d_]{2}", text)]
    names, styles = [], package.need("styles").root
    word_own = {e.get(VAL) for style in styles.iter(q("w:style")) if style.get(q("w:customStyle")) is None
                for e in style.iterchildren(q("w:link"))}  # "Heading 1 Char" and the like
    for style in styles.iter(q("w:style")):
        if style.get(q("w:customStyle")) in ("1", "true", "on") and style.get(q("w:styleId")) not in word_own:
            names += [e.get(VAL, "") for e in style.iterchildren(q("w:name"), q("w:aliases"))]
    names = [n for n in names if not n.startswith("HC ")]
    if names:
        items.append(f"Names of the template's own styles: {', '.join(names)}")
    return items


def _story_text(package: Package, part: Part, label: str, at=None) -> list[str]:
    items, paragraphs, tables = [], 0, []

    def add(e, text: str, what: str = "") -> None:
        text = " ".join(text.split())
        if text:
            place, box = [label], next(e.iterancestors(BOX), None) is not None
            cells = [c for c in e.iterancestors(TC)]
            if cells:
                row, table = cells[-1].getparent(), next(cells[-1].iterancestors(TBL))
                if table not in tables:
                    tables.append(table)
                place.append(f"table {tables.index(table) + 1}, row {list(table.iterchildren(TR)).index(row) + 1}, "
                             f"cell {list(row.iterchildren(TC)).index(cells[-1]) + 1}")
            elif not what and not box:
                place.append(f"paragraph {paragraphs}")
            if box:
                place.append("text box")
            items.append(f"{', '.join([*place, what] if what else place)}: {text}")

    for e in part.root.iter():
        if e is at:
            label, paragraphs, tables = "Text after the report", 0, []
        if e.tag == TBL and next(e.iterancestors(TBL), None) is None:
            tables.append(e)
        elif e.tag == P:
            text = paragraph_text(e)
            if text.strip() and next(e.iterancestors(TC, BOX), None) is None:
                paragraphs += 1
            add(e, text)
        elif e.tag in (q("w:drawing"), q("w:pict")):
            for text in _picture_text(e):
                add(e, text, "picture")
        elif e.tag in (q("w:tblCaption"), q("w:tblDescription")):
            add(e, e.get(VAL, ""), "alternative text")
        elif e.tag == q("v:textpath"):
            add(e, e.get("string", ""), "watermark")
        if e.get(q("r:id")) in part.rels and part.rels[e.get(q("r:id"))].external:
            anchor = e.get(q("w:anchor"))
            add(e, part.rels[e.get(q("r:id"))].target + (f"#{anchor}" if anchor else ""), "link")
        elif e.tag.startswith(f"{{{_NS['v']}}}") and e.get("href"):
            add(e, e.get("href"), "link")
        if e.tag in (q("w:hyperlink"), q("a:hlinkClick")):
            add(e, e.get(q("w:tooltip")) or e.get("tooltip") or "", "tip on a link")
    items += [f"{label}, field code: {' '.join(f.code.split())}" for f in _fields(part.root) if f.word not in _COUNTERS]
    for rel in part.rels.values():
        if rel.kind in ("chart", "chartEx", "diagramData"):
            words = [t.text.strip() for t in package.part(rel.target).root.iter()
                     if local(t) in ("t", "v", "pt") and (t.text or "").strip()]
            words = [w for w in dict.fromkeys(words) if not re.fullmatch(r"[-\d.,Ee+]+", w)]
            if words:
                items.append(f"{label}, {'diagram' if rel.kind == 'diagramData' else 'chart'}: {', '.join(words)}")
    return items


def _picture_text(e) -> list[str]:
    alternative = dict.fromkeys(
        text for x in e.iter() if local(x) in ("docPr", "cNvPr") or x.tag.startswith(f"{{{_NS['v']}}}")
        for text in (x.get("descr"), x.get("title"), x.get("alt")) if text and text.strip())
    found = [f"alternative text {text}" for text in alternative]
    if next(e.iter(q("a:blip"), q("v:imagedata")), None) is not None:
        if not found:
            found.append("no alternative text, look at the picture itself")
        crops = [v for x in e.iter(q("a:srcRect")) for v in x.attrib.values()]
        crops += [v for x in e.iter(q("v:imagedata")) for k, v in x.attrib.items() if k.startswith("crop")]
        if any(v.strip("0%f") for v in crops):
            found.append("cropped, and the part you do not see is still in the file")
    return found
