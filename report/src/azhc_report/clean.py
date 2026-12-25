"""Opens a company's Word file and takes out everything a new report must not carry over.

The company often gives an old client report. The new file is built from an empty package, and
only parts of a known kind that the kept content uses are copied into it. A kind of part that
this module does not know can therefore never slip through.
"""
import io
import json
import posixpath
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlsplit

from lxml import etree

from .model import InputError
from .pictures import clean_picture, picture_format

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

# The names of Word's built-in styles and of the fonts that come with Office. Any other name was made up by someone.
_NAMES = json.loads((Path(__file__).resolve().parent / "data" / "office-names.json").read_text(encoding="utf-8"))
WORD_STYLES = {name.lower() for name in _NAMES["styles"]}
OFFICE_FONTS = {name.lower() for name in _NAMES["fonts"]}

_FIX = "Correct the template, or give another Word file in the brand file (field template)."


def local(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def names_of(text: str) -> set:
    return {q(name if ":" in name else f"w:{name}") for name in text.split()}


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


def local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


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


_BREAKS = re.compile("[\t\n\x0b\x0c\r\x85\u2028\u2029]+")
_FORBIDDEN = re.compile("[^\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def one_line(value) -> str:
    """A value that goes into the report: one line, without the characters that XML does not allow."""
    return "" if value is None else _FORBIDDEN.sub("", _BREAKS.sub(" ", str(value)))


def is_web_address(url: str) -> bool:
    """Whether the report can link to it: a whole http or https address without spaces."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc) and url.isprintable() and " " not in url


def paragraph_text(paragraph) -> str:
    return "".join(map(node_text, own_nodes(paragraph)))


# ---------- the package

_REL_TYPE = re.compile(r"http://(?:schemas\.openxmlformats\.org|schemas\.microsoft\.com|purl\.oclc\.org)/(?:[\w-]+/)*"
                       r"(?:relationships|metadata)/(?:metadata/)?([\w-]+)")
_EXTENSIONS = {"image/png": "png", "image/jpeg": "jpeg", "image/jpg": "jpeg", "image/pjpeg": "jpeg", "image/gif": "gif",
               "image/tiff": "tiff", "image/bmp": "bmp", "image/x-emf": "emf", "image/emf": "emf", "image/x-wmf": "wmf",
               "image/wmf": "wmf", "application/vnd.openxmlformats-officedocument.obfuscatedfont": "odttf",
               "application/x-font-ttf": "ttf", "application/x-fontdata": "fntdata"}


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
            known = _REL_TYPE.fullmatch(e.get("Type", ""))
            kind, target = known[1] if known else "of an unknown kind", e.get("Target", "")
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
            if kind.endswith("xml") and not kind.startswith("image/"):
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

    def kept(self) -> list:
        """The document and every part that it still leads to."""
        found = [self.document]
        for part in found:
            targets = dict.fromkeys(self.part(r.target) for r in part.rels.values() if not r.external)
            found += [t for t in targets if t not in found]
        return found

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
                    folder = {"image": "media/", "theme": "theme/", "font": "fonts/", "chart": "charts/"}
                    folder = folder.get(rel.kind, "")
                    extension = "xml" if target.root is not None else _EXTENSIONS[target.content_type.lower()]
                    names[target] = f"/word/{folder}{rel.kind}{counts[rel.kind]}.{extension}"
                order.append(target)
        space = f"{_PACKAGE}/content-types"
        types = etree.Element(f"{{{space}}}Types", nsmap={None: space})
        etree.SubElement(types, f"{{{space}}}Default", Extension="rels",
                         ContentType=f"{_PACKAGE_TYPE}.relationships+xml")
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

_REMOVE = names_of(
    "rPrChange pPrChange sectPrChange tblPrChange tblPrExChange tblGridChange trPrChange tcPrChange "
    "numberingChange cellMerge cellIns "
    "w14:customXmlConflictInsRangeStart w14:customXmlConflictInsRangeEnd w14:customXmlConflictDelRangeStart "
    "w14:customXmlConflictDelRangeEnd moveFromRangeStart moveFromRangeEnd moveToRangeStart moveToRangeEnd "
    "customXmlInsRangeStart customXmlInsRangeEnd customXmlDelRangeStart customXmlDelRangeEnd "
    "customXmlMoveFromRangeStart customXmlMoveFromRangeEnd customXmlMoveToRangeStart customXmlMoveToRangeEnd "
    "commentRangeStart commentRangeEnd commentReference annotationRef permStart permEnd proofErr "
    "lastRenderedPageBreak divId printerSettings rsid smartTagPr customXmlPr sdtPr sdtEndPr")
_DELETED = names_of("del moveFrom w14:conflictDel")
_UNWRAP = names_of("ins moveTo w14:conflictIns sdt sdtContent customXml smartTag")
_OFFICE_SPACE = re.compile(r"http://schemas\.(openxmlformats\.org|microsoft\.com)/|urn:schemas-microsoft-com:|"
                           r"http://www\.w3\.org/")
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
        choices = [c for c in e.iterchildren(q("mc:Choice"))
                   if all(_OFFICE_SPACE.match(c.nsmap.get(p) or "") for p in c.get("Requires", "").split())]
        keep = choices[0] if choices else e.find(q("mc:Fallback"))
        for other in list(e):
            if other is not keep:
                e.remove(other)
        if not choices:
            if keep is not None:
                _unwrap(keep)
            _unwrap(e)
    for e in list(root.iter(*_REMOVE)):
        _drop(e)
    for e in list(root.iter(*_UNWRAP)):
        _unwrap(e)
    for e in list(root.iter(q("w:cellDel"), *_DELETED)):
        if e.tag == q("w:cellDel") or local(e.getparent()) == "trPr":
            gone = next(e.iterancestors(TC if e.tag == q("w:cellDel") else TR), None)
            while gone is not None and gone.getparent() is not None:
                parent = gone.getparent()
                parent.remove(gone)
                empty = {TR: TC, TBL: TR}.get(parent.tag)
                gone = parent if empty and parent.find(empty) is None else None
    marks = [(p, find(p, "w:pPr/w:rPr")) for p in root.iter(P)]
    joined = [p for p, mark in marks if mark is not None and any(e.tag in _DELETED for e in mark)]
    for e in list(root.iter(*_DELETED)):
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
_OUTSIDE = {"INCLUDEPICTURE", "INCLUDETEXT", "INCLUDE", "IMPORT", "LINK", "DDE", "DDEAUTO", "DATABASE", "RD"}


_MARKS = '"\u201c\u201d\u201e'  # Word takes curly quotation marks too
_TOKENS = re.compile(rf"[{_MARKS}](?P<text>[^{_MARKS}]*)(?:[{_MARKS}]|$)|\\(?P<switch>\S)|(?P<word>[^\s\\{_MARKS}]+)")
_FORMULA = re.compile(rf"[{_MARKS}][^{_MARKS}]*(?:[{_MARKS}]|$)|\\\*\s*\w+|\\\S|<>|<=|>=|[=<>]|[^\s<>=\\{_MARKS}]+")
_INNER = "\ufffc"  # stands for a field inside the code, and for each character of its stored result


@dataclass
class _Field:
    head: list = field(default_factory=list)  # from the start mark up to the separator
    result: list = field(default_factory=list)
    separated: bool = False
    pieces: list = field(default_factory=list)  # the code: [node, its text, is it the result of an inner field]
    simple: object = None  # the w:fldSimple element, for the short form
    end: object = None

    @property
    def code(self) -> str:
        return "".join(text for node, text, _ in self.pieces if node is not None)

    @property
    def first(self):
        """The first node of the code, to say where the field stands."""
        return next((node for node, _, _ in self.pieces if node is not None), None)

    @property
    def syntax(self) -> str:
        """The code as Word reads it. What an inner field gave cannot open or close a quotation."""
        return "".join(_INNER * len(text) if inner else text for _, text, inner in self.pieces)

    @property
    def word(self) -> str:
        match = re.match(r"\s*(=|\w+)", self.syntax)
        return match[1].upper() if match else ""

    def edit(self, changes: list) -> None:
        """Applies (start, end, new text) to the code, also when it is split over runs. An inner
        field keeps its place: only the text around it changes."""
        parts = []
        for start, end, new in changes:
            old_parts, new_parts = (re.split(f"({_INNER}+)", text) for text in (self.syntax[start:end], new))
            if old_parts[1::2] == new_parts[1::2]:
                for old, wanted in zip(old_parts, new_parts):
                    if old != wanted:
                        parts.append((start, start + len(old), wanted))
                    start += len(old)
        for start, end, new in sorted(parts, reverse=True):
            at = 0
            for piece in self.pieces:
                node, text, _ = piece
                first, last = max(start - at, 0), min(end - at, len(text))
                at += len(text)
                if first < last:
                    piece[1], new = text[:first] + new + text[last:], ""
                    if self.simple is not None:
                        node.set(q("w:instr"), piece[1])
                    elif node is not None:
                        node.text = piece[1]

    def _value(self, *switches: str):
        """The token after a switch."""
        tokens = list(_TOKENS.finditer(self.syntax))
        return next((b for a, b in zip(tokens, tokens[1:]) if (a["switch"] or "").lower() in switches
                     and b["switch"] is None), None)

    def _arguments(self, *switches: str) -> list:
        """The tokens after the field's name that are not switches or the value of one of these switches."""
        found, before = [], None
        for token in list(_TOKENS.finditer(self.syntax))[1:]:
            if token["switch"] is None and (before or "").lower() not in switches:
                found.append(token)
            before = token["switch"]
        return found

    def bookmarks(self) -> list:
        """The places in the code, as (start, end), that hold the name of a bookmark."""
        found = []
        if self.word in ("REF", "PAGEREF", "NOTEREF"):
            found = self._arguments("*", "#", "@", "d")[:1]
        elif self.word == "HYPERLINK":
            found = [self._value("l")]
        elif self.word == "TOC":
            found = [self._value("b")]
        elif self.word == "SEQ":  # the first name is that of the sequence
            found = self._arguments("*", "#", "@", "r", "s")[1:2]
        elif self.word in ("=", "IF"):
            return self._formula()
        return [t.span("text" if t["text"] is not None else "word") for t in found if t is not None]

    def _formula(self) -> list:
        """The words of a formula, or of the two sides of a comparison. What follows a comparison
        are texts, with or without quotation marks."""
        found, sides, before = [], 0, ""
        start = re.match(r"\s*(=|\w+)", self.syntax).end()
        for t in _FORMULA.finditer(self.syntax, start):
            if self.word == "IF":
                if sides == 2 and not (before[-1:] in "+-*/^(," or t[0][0] in "+-*/^),"):
                    break
                if sides == 1:
                    sides = 2
                elif sides == 0 and re.fullmatch("[<>=]+", t[0]):
                    sides = 1
            if t[0][0] not in _MARKS + "\\":
                found += [(t.start() + m.start(), t.start() + m.end())
                          for m in re.finditer(r"\b[^\W\d]\w*\b(?!\()", t[0])]  # not the name of a function
            before = t[0]
        return found

    def use_style_names(self, names: "_StyleNames") -> None:
        """Replaces the second names of styles, which are about to go, by the first."""
        syntax = self.syntax
        if self.word == "STYLEREF":
            match = re.match(rf"\s*\w+\s+(?:[{_MARKS}](?P<text>[^{_MARKS}]*)|(?P<word>[^\\{_MARKS}]+?)\s*(?:\\|$))",
                             syntax)
            if match and match["text"] is None and names.first(match["word"]) == match["word"]:
                match = re.match(r"\s*\w+\s+(?P<text>(?!))?(?P<word>[^\s\\]+)", syntax)
            change = names.first
        elif self.word == "TOC":
            match = self._value("t")
            if match and match["text"] is None:
                match = re.compile(r"(?P<text>(?!))?(?P<word>.+?)\s*(?:\\|$)", re.S).match(syntax, match.start())
            change = names.first_in_list
        else:
            return
        if match:
            kind = "word" if match["text"] is None else "text"
            old, new = match[kind], change(match[kind])
            if new != old:
                self.edit([(*match.span(kind), new if kind == "text" else f'"{new}"')])

    def make_plain(self) -> None:
        if self.simple is not None:
            _unwrap(self.simple)
        else:
            for node in (*self.head, self.end):
                _drop(node)

    def clear_result(self) -> None:
        for node in list(self.simple) if self.simple is not None else self.result:
            _drop(node)


def fields(root) -> tuple[list, bool]:
    """The fields of a part, inner ones first, and whether each of them is complete."""
    done, open_, complete = [], [], True
    for run in root.iter(R):
        for node in list(run):
            kind = node.get(q("w:fldCharType")) if node.tag == q("w:fldChar") else None
            if kind == "begin":
                outer = next((f for f in reversed(open_) if not f.separated), None)
                if outer is not None:
                    outer.pieces.append([None, _INNER, False])
                open_.append(_Field())
            elif kind and not open_ or kind == "separate" and open_[-1].separated:
                complete = False
            elif kind == "end":
                open_[-1].end = node
                done.append(open_.pop())
            elif node.tag == q("w:instrText"):
                # The result of a field that stands in the code of another one belongs to that code.
                owner = next((f for f in reversed(open_) if not f.separated), None)
                if owner is None:
                    complete = False
                else:
                    owner.pieces.append([node, node.text or "", owner is not open_[-1]])
            for f in open_:
                (f.result if f.separated else f.head).append(node)
            if kind == "separate" and open_:
                open_[-1].separated = True
    done += [_Field(pieces=[[e, e.get(q("w:instr"), ""), False]], simple=e) for e in root.iter(q("w:fldSimple"))]
    return done, complete and not open_


# ---------- cleaning

# Kinds that a part uses without naming them in its text.
_IMPLICIT = {"styles", "numbering", "settings", "fontTable", "theme", "footnotes", "endnotes",
             "chartStyle", "chartColorStyle", "themeOverride"}
_REFERENCED = {"header", "footer", "image", "hyperlink", "font", "chart", "chartEx", "chartUserShapes",
               "diagramData", "diagramLayout", "diagramQuickStyle", "diagramColors", "diagramDrawing"}
_SETTINGS = names_of(
    "embedTrueTypeFonts embedSystemFonts saveSubsetFonts mirrorMargins alignBordersAndEdges "
    "bordersDoNotSurroundHeader bordersDoNotSurroundFooter gutterAtTop defaultTabStop autoHyphenation "
    "consecutiveHyphenLimit hyphenationZone doNotHyphenateCaps defaultTableStyle evenAndOddHeaders "
    "bookFoldRevPrinting bookFoldPrinting bookFoldPrintingSheets characterSpacingControl printTwoOnOne "
    "strictFirstAndLastChars noLineBreaksAfter noLineBreaksBefore footnotePr endnotePr compat themeFontLang "
    "clrSchemeMapping decimalSymbol listSeparator displayBackgroundShape noPunctuationKerning m:mathPr")
_SHAPE_SETTINGS = {"useLocalDpi", "cNvPr", "decorative", "hiddenFill", "hiddenLine", "hiddenEffects", "dataModelExt"}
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
    stories = _settle_stories(package)
    if not len(body) or body[-1].tag != SECTPR:
        etree.SubElement(body, SECTPR)
    marker = _find_marker(package, body, stories)
    settings = package.need("settings")
    sections = _sections(body, is_on(find(settings.root, "w:evenAndOddHeaders")))
    background = find(document.root, "w:background")
    if marker is None:
        if background is not None:  # the colour or picture behind the old report's pages
            document.root.remove(background)
        for e in settings.root.findall(q("w:displayBackgroundShape")):
            settings.root.remove(e)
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


def clean_saved(path: Path) -> bytes:
    """A report that Word has saved, without what Word adds about the person who runs it: properties,
    revision IDs and its own settings. The report is complete, so no {{report}} is looked for."""
    package = Package(Path(path))
    _settle_stories(package)
    _clean_kept(package, package.need("settings"))
    return package.save()


def _settle_stories(package: Package) -> list:
    document = package.document
    stories = [document] + [package.part(r.target) for r in document.rels.values()
                            if r.kind in ("header", "footer", *_NOTES) and not r.external]
    for part in dict.fromkeys(stories):
        settle(part.root)
    return stories


def _find_marker(package: Package, body, stories: list):
    found = [(part, p) for part in dict.fromkeys(stories) for p in part.root.iter(P)
             if MARKER.search(paragraph_text(p))]
    if not found:
        return None
    where = ("Put {{report}} once, on a line of its own in the text of the document: not in a table, a text box, a "
             "header, a footer, a note or a table of contents.")
    if len(found) > 1:
        raise package.error(f"{{{{report}}}} is there {len(found)} times. {where}")
    p = found[0][1]
    inside = {node for f in fields(package.document.root)[0] for node in f.result}
    if p.getparent() is not body or any(n in inside or n.getparent().getparent().tag == q("w:fldSimple")
                                        for n in own_nodes(p)):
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
    for name in (*_HEADERS, *names_of("type footnotePr endnotePr formProt")):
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
            before = {*_HEADERS, *names_of("footnotePr endnotePr type pgSz")}
            setup.insert(sum(c.tag in before for c in setup), e)


_THIN = (f'<w:pPr {W}><w:spacing w:before="0" w:after="0" w:line="20" w:lineRule="exact"/>'
         '<w:rPr><w:sz w:val="2"/></w:rPr></w:pPr>')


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
    if next(p.iter(*names_of("drawing pict object")), None) is None:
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
    _clean_settings(settings.root)
    styles, numbering = package.need("styles"), package.need("numbering")
    for part in (styles, numbering, settings):
        settle(part.root)
    stories = [document, *_notes(package, settings)]
    stories += dict.fromkeys(package.part(document.rels[e.get(q("r:id"))].target)
                             for e in document.root.iter(*_HEADERS) if e.get(q("r:id")) in document.rels)
    _clean_fields(package, stories, _StyleNames(styles.root))
    _drop_unused_numbering(numbering.root, [*(s.root for s in stories), styles.root])
    _clean_styles(styles.root, [*(s.root for s in stories), styles.root, numbering.root, settings.root])
    kept = [document]
    for part in kept:
        _clean_part(package, part)
        targets = dict.fromkeys(package.part(r.target) for r in part.rels.values() if not r.external)
        kept += [target for target in targets if target not in kept]
    _drop_unused_fonts(kept)
    for part in kept:
        _number_rels(package, part)
        if part.root is not None:
            _drop_unused_namespaces(part.root)


_COMPAT = {"compatibilityMode", "overrideTableStyleFontSizeAndJustification", "enableOpenTypeFeatures",
           "doNotFlipMirrorIndents", "differentiateMultirowTableHeaders", "useWord2013TrackBottomHyphenation",
           "allowHyphenationAtTrackBottom", "allowTextAfterFloatingTableBreak"}


def _clean_settings(root) -> None:
    for e in list(root):
        # Two settings are one character and two are lists of characters. More than that is not a setting.
        value = e.get(VAL, "") if local(e) in ("decimalSymbol", "listSeparator") else ""
        letters = e.get(VAL, "") if local(e).startswith("noLineBreaks") else ""
        if e.tag not in _SETTINGS or len(value) > 1 or re.search("[A-Za-z]{2}", letters):
            root.remove(e)
    for e in list(root.iter(q("w:compatSetting"))):
        if e.get(q("w:name")) not in _COMPAT or not e.get(VAL, "").isdigit():
            e.getparent().remove(e)
        else:
            e.set(q("w:uri"), "http://schemas.microsoft.com/office/word")


_STYLE_REFERENCES = names_of("pStyle rStyle tblStyle basedOn next link numStyleLink styleLink defaultTableStyle")


_WORD_IDS = {"normal table": "TableNormal", "macro": "MacroText", "annotation text": "CommentText",
             "annotation reference": "CommentReference", "annotation subject": "CommentSubject"}


class _StyleNames:
    """The names and the second names (aliases) of the styles, to look up without case."""

    def __init__(self, styles):
        self.known, self.names = {}, set()
        for style in styles.iter(q("w:style")):
            name, aliases = find(style, "w:name"), find(style, "w:aliases")
            if name is None or not name.get(VAL):
                continue
            name = name.get(VAL)
            shown = name
            if name.lower() in WORD_STYLES:  # the file has "heading 1" and "toc 1" for what Word shows as:
                shown = re.sub("^Toc", "TOC", name[0].upper() + name[1:])
            for alias in (aliases.get(VAL, "") if aliases is not None else "").split(","):
                if alias.strip():
                    self.known.setdefault(self._key(alias), shown)
            self.names.add((self._key(name), shown))
        self.known.update(self.names)  # a name goes before the same alias of another style
        self.names = {key for key, _ in self.names}

    @staticmethod
    def _key(text: str) -> str:
        return " ".join(text.split()).casefold()

    def first(self, text: str) -> str:
        """The first name for an alias, or for the form "Heading 1,Alias" that Word also writes."""
        if self._key(text) in self.names:
            return text
        found = {self.known.get(self._key(part)) for part in re.split("[,;]", text)}
        return self.known.get(self._key(text)) or (found.pop() or text if len(found) == 1 else text)

    def first_in_list(self, text: str) -> str:
        """The same for a list of styles and levels, "Heading 1,1,Title,2", with commas or semicolons."""
        level = re.search(r"([,;])\s*\d\s*(?=[,;]|$)", text)
        separator = level[1] if level else ";" if ";" in text and "," not in text else ","
        out, group = [], set()
        for item in text.split(separator):
            if re.fullmatch(r"\s*\d\s*", item):
                group = set()
            elif item.strip():
                style = self.known.get(self._key(self.first(item)))
                if style is not None and style in group:
                    continue  # a second name of the style before it
                group.add(style)
                item = self.first(item)
            out.append(item)
        return separator.join(out)


def _clean_styles(styles, users: list) -> None:
    """Drops the second names of styles, which Word hides, and gives a style whose ID does not
    follow from its name a new ID. Nothing the reader sees changes."""
    for e in list(styles.iter(q("w:aliases"), q("w:lsdException"))):
        if e.tag == q("w:aliases") or e.get(q("w:name"), "").lower() not in WORD_STYLES:
            e.getparent().remove(e)
    ids, taken = {}, set()
    for style in styles.iter(q("w:style")):
        old, name = style.get(q("w:styleId"), ""), find(style, "w:name")
        if name is None:  # Word repairs a style without a name, so give it one
            name = etree.Element(q("w:name"))
            name.set(VAL, f"Style {len(ids) + 1}")
            style.insert(0, name)
        words = re.findall(r"[A-Za-z0-9]+", name.get(VAL, ""))
        wanted = "".join(w[0].upper() + w[1:] for w in words) or "Style"
        plain = re.sub(r"[-_]", "", old)  # Word writes DarkList-Accent3 for "Dark List Accent 3"
        fits = (re.fullmatch(re.escape(wanted) + r"\d*", plain, re.I)
                or old == _WORD_IDS.get(name.get(VAL, "").lower().removesuffix(" char")))
        if not fits or old.lower() in taken:
            old = next(i for i in (wanted, *(f"{wanted}{n}" for n in range(1, 10000))) if i.lower() not in taken)
        taken.add(old.lower())
        ids.setdefault(style.get(q("w:styleId"), ""), old)
        style.set(q("w:styleId"), old)
    for root in users:
        for e in list(root.iter(*_STYLE_REFERENCES)):
            if e.get(VAL) in ids:
                e.set(VAL, ids[e.get(VAL)])
            else:  # Word ignores a style that is not there
                e.getparent().remove(e)


def _number_rels(package: Package, part: Part) -> None:
    """Gives the relationships plain IDs, which some programs make from the name of a file."""
    new = {old: f"rId{n}" for n, old in enumerate(part.rels, 1)}
    drawings = [e for r in part.rels.values() if r.kind == "diagramData" and not r.external
                for e in package.part(r.target).root.iter() if local(e) == "dataModelExt"]
    part.rels = {new[old]: rel for old, rel in part.rels.items()}
    for e in part.root.iter() if part.root is not None else ():
        for name, value in e.attrib.items():
            if _is_rel_id(name) and value:
                e.set(name, new[value])
    for e in drawings:
        e.set("relId", new[e.get("relId")]) if e.get("relId") in new else e.attrib.pop("relId", None)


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


def _clean_fields(package: Package, stories: list, names: "_StyleNames") -> None:
    """Keeps the fields that still work and turns the others into their result. Drops the
    bookmarks that nothing refers to and gives the others plain names: a name can hold a client's."""
    bookmark, hyperlink, anchor = q("w:bookmarkStart"), q("w:hyperlink"), q("w:anchor")
    marks = {e.get(q("w:name"), "").lower() for s in stories for e in s.root.iter(bookmark)}
    new = {}

    def rename(name: str) -> str:
        key = name.lower()
        if key not in marks:
            return name
        if key not in new:
            new[key] = name if re.fullmatch(r"_(Toc|Ref|Hlk)\d+", name) else f"Bookmark{len(new) + 1}"
        return new[key]

    for story in stories:
        for e in list(story.root.iter(q("w:fldData"), q("w:ffData"))):
            e.getparent().remove(e)
        found, complete = fields(story.root)
        if not complete:
            raise package.error("a field in the pages or headers you keep is not complete, so Word shows an error or "
                                "nothing in its place. Open the template in Word, press Alt+F9, delete that field and "
                                "save the file.")
        for f in found:
            if f.word in _OUTSIDE:
                raise package.error(f"the field {f.code.strip()} is linked to something outside the file. Open the "
                                    "template in Word, click the field and press Ctrl+Shift+F9 to make it plain.")
            places = [(start, end, f.syntax[start:end]) for start, end in f.bookmarks()]
            if f.word not in _LIVE or f.word in ("REF", "PAGEREF", "NOTEREF") and any(
                    name.lower() not in marks for _, _, name in places):
                f.make_plain()
                continue
            if f.word == "STYLEREF" and story is not package.document:
                f.clear_result()  # Word fills it in on every page, and what is stored is the old report's heading
            f.edit([(start, end, rename(name)) for start, end, name in places])
            f.use_style_names(names)
        for e in list(story.root.iter(hyperlink)):
            if e.get(q("r:id")):
                continue
            if e.get(anchor, "").lower() in marks:
                e.set(anchor, rename(e.get(anchor)))
            else:
                _unwrap(e)
        for rel in story.rels.values():
            if rel.external and rel.target.startswith("#"):
                rel.target = "#" + rename(rel.target[1:])
    for story in stories:
        gone = set()
        for e in list(story.root.iter(bookmark, q("w:bookmarkEnd"))):
            key = e.get(q("w:name"), "").lower()
            if e.tag == bookmark and key in new:
                e.set(q("w:name"), new[key])
            elif e.tag == bookmark or e.get(q("w:id")) in gone:
                gone.add(e.get(q("w:id")))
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
            if name == "Requires" or local_name(name) in ("Ignorable", "ProcessContent", "MustUnderstand"):
                known = [v for v in value.split() if _OFFICE_SPACE.match(e.nsmap.get(v.split(":")[0]) or "")]
                keep |= {v.split(":")[0] for v in known}
                e.set(name, " ".join(known))
    etree.cleanup_namespaces(root, keep_ns_prefixes=list(keep))


def _clean_part(package: Package, part: Part) -> None:
    kind = part.content_type.lower()
    if part.root is None:
        part.rels = {}
        if kind not in _EXTENSIONS:
            raise package.error("the pages you keep hold a file that the builder does not know. Open the template in "
                                "Word and replace its pictures with PNG pictures.")
        if kind.startswith("image/"):
            try:
                part.data = clean_picture(part.data)
            except ValueError as e:
                raise package.error(f"a picture in the pages you keep cannot be read, {e}. Open the template in Word, "
                                    "delete the picture and insert it again.") from e
        return
    root = part.root
    if "chart" in kind:
        _clean_chart(root)
    elif part.name and "diagram" in kind:
        _clean_diagram(root)
    _clean_names(root)
    _refuse_links(package, part)
    _clean_shapes(root)
    used = _used_ids(part)
    for rid, rel in part.rels.items():
        if rid in used and rel.kind == "diagramData" and not rel.external:
            used = used | {e.get("relId") for e in package.part(rel.target).root.iter() if local(e) == "dataModelExt"}
    for rid, rel in list(part.rels.items()):
        if rid in used and rel.kind not in _REFERENCED | _IMPLICIT:
            raise package.error(f"the pages you keep hold something that the builder cannot check ({rel.kind}). "
                                "Open the template in Word and replace it with a picture or plain text.")
        if rid not in used and (rel.kind not in _IMPLICIT or rel.external):
            del part.rels[rid]


def _is_rel_id(attribute: str) -> bool:
    return attribute.startswith(f"{{{_OFFICE}}}") or attribute == q("o:relid")


def _used_ids(part: Part) -> set:
    return {v for e in part.root.iter() for k, v in e.attrib.items() if _is_rel_id(k) and v}


def _refuse_links(package: Package, part: Part) -> None:
    advice = "Open the template in Word and put the picture or object itself in, or remove it."
    for e in part.root.iter():
        # What is both stored and linked keeps the stored copy.
        if e.tag == q("a:blip") and e.get(q("r:embed")):
            e.attrib.pop(q("r:link"), None)
        elif e.tag in (q("v:imagedata"), q("v:fill"), q("v:stroke")):
            if e.get(q("r:id")) or e.get(q("o:relid")):
                for name in (q("r:href"), q("r:pict"), "src", q("o:href"), q("o:althref")):
                    e.attrib.pop(name, None)
            elif e.get("src") or e.get(q("o:href")):
                source = e.get("src") or e.get(q("o:href"))
                raise package.error(f"the picture {source} is linked, not stored in the file. {advice}")
    for rid in sorted(_used_ids(part)):
        rel = part.rels.get(rid)
        if rel is None:
            raise package.damaged(f"{part.name} asks for {rid}, which is not there")
        if rel.external and rel.kind != "hyperlink":
            raise package.error(f"{unquote(rel.target)} is linked, not stored in the file. {advice}")


def _clean_chart(root) -> None:
    """A chart keeps what it shows. The workbook behind it can hold far more, so it goes."""
    for e in list(root.iter()):
        if local(e) in ("externalData", "pivotSource", "extLst", "printSettings") and e.getparent() is not None:
            e.getparent().remove(e)
        elif local(e) == "f":
            e.text = "Sheet1!$A$1"  # a formula is required, and the old one names the client's sheet


def _clean_diagram(root) -> None:
    for e in list(root.iter()):
        if e.getparent() is not None and e.getparent() is root and local(e) in ("title", "desc", "catLst"):
            root.remove(e)
        for name in ("phldrT", "loCatId", "qsCatId", "csCatId"):
            e.attrib.pop(name, None)


_LANGUAGE = re.compile(r"[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8}){0,3}|[0-9A-Fa-f]{4}")
_HIDDEN = (q("w:tgtFrame"), q("w:docLocation"), "tgtFrame", "action", "invalidUrl", "bmk", "equationxml", "class",
           "target", "macro", "textlink", q("o:gfxdata"), q("o:title"), q("o:ole"), q("o:master"))


def _clean_names(root) -> None:
    """Takes out what no reader sees and Word does not need."""
    for e in list(root.iter()):
        if e is not root and (not _OFFICE_SPACE.match(e.tag[1:]) or e.tag in _INVISIBLE):
            if e.getparent() is not None:
                e.getparent().remove(e)
            continue
        e.tail = None
        if e.tag.startswith(f"{{{_NS['w']}}}") and local(e) not in ("t", "instrText"):
            e.text = None
        for name, value in list(e.attrib.items()):
            space = name[1:] if name.startswith("{") else _OFFICE
            language = local_name(name) in ("lang", "altLang") or local(e) in ("lang", "themeFontLang")
            if not _OFFICE_SPACE.match(space) or name in _HIDDEN or language and not _LANGUAGE.fullmatch(value):
                del e.attrib[name]
        if e.tag == TC:
            e.attrib.pop(q("w:id"), None)
        elif e.tag == q("a:fld"):
            e.attrib.pop("type", None)
        elif local(e) in ("theme", "clrScheme", "fontScheme", "fmtScheme"):
            e.set("name", "Report")
        elif local(e) in ("custClr", "effectDag", "cont"):
            e.attrib.pop("name", None)
        elif local(e) == "graphicData" and not _OFFICE_SPACE.match(e.get("uri", "")):
            drawing = next(e.iterancestors(q("w:drawing")), None)
            if drawing is not None:  # a shape of another program, which Word cannot show
                _drop(drawing)
        elif e.tag == q("a:prstGeom"):
            for guide in list(e.iter(q("a:gd"))):
                if not re.fullmatch(r"adj\d*|[hv]f", guide.get("name", "")):
                    guide.getparent().remove(guide)
        elif e.tag == q("a:custGeom"):
            _clean_geometry(e)


_INVISIBLE = names_of("headers a:snd o:signatureline control")


def _clean_geometry(shape) -> None:
    """The points of a drawn shape can have names of their own."""
    names = {}
    for guide in shape.iter(q("a:gd")):
        names.setdefault(guide.get("name"), f"g{len(names) + 1}")
    for e in shape.iter():
        for name, value in e.attrib.items():
            e.set(name, " ".join(names.get(word, word) for word in value.split(" ")))


_EXTENSION = re.compile(r"\{[0-9A-Fa-f-]{36}\}|http://schemas\.microsoft\.com/office/\S+")


def _clean_shapes(root) -> None:
    for e in [e for e in root.iter() if local(e) == "extLst"]:
        for extension in list(e):
            known = _EXTENSION.fullmatch(extension.get("uri", ""))
            if not known or not {local(c) for c in extension} & _SHAPE_SETTINGS:
                e.remove(extension)
        if not len(e):
            e.getparent().remove(e)
    # An embedded file went above, and stays as the picture that Word shows for it.
    for e in list(root.iter(q("o:OLEObject"), q("w:objectEmbed"), q("w:objectLink"))):
        e.getparent().remove(e)
    for e in list(root.iter(q("w:object"))):
        if not len(e):
            _drop(e)
        elif find(e, "w:drawing") is not None:
            _unwrap(e)
        else:
            e.tag = q("w:pict")
            e.attrib.clear()
    # Word names a shape after the file that the picture came from.
    vml, shapes = f"{{{_NS['v']}}}", {}
    for e in root.iter():
        if local(e) in ("docPr", "cNvPr") and "name" in e.attrib:
            e.set("name", f"Object {number(e.get('id'), 1)}")
        if e.tag.startswith(vml):
            if not re.fullmatch(r"_x0000_[a-z]+\d+", e.get(q("o:spid"), "_x0000_s1")):
                del e.attrib[q("o:spid")]
            if e.get("id") and not (local(e) == "shapetype" and re.fullmatch(r"_x0000_t\d+", e.get("id"))):
                shapes.setdefault(e.get("id"), f"shape{len(shapes) + 1}")
                e.set("id", shapes[e.get("id")])
    for e in root.iter():
        if e.tag.startswith(vml) and e.get("type", "")[1:] in shapes:
            e.set("type", "#" + shapes[e.get("type")[1:]])
        if "mso-next-textbox:#" in e.get("style", ""):
            e.set("style", re.sub(r"(mso-next-textbox:#)([^;]+)", lambda m: m[1] + shapes.get(m[2], "none"),
                                  e.get("style")))


# ---------- what is left, for the person who checks the report

def kept_text(cleaned: Cleaned, ours: tuple = ()) -> list[str]:
    """Everything with words in it that comes from the template, each with its place, so that an
    old client name left there is seen. `ours` are the names of the report's own styles."""
    package, document = cleaned.package, cleaned.package.document
    items = _part_items(package, document, "Text before the report", cleaned.at if cleaned.has_marker else None)
    setups, done = list(document.root.iter(SECTPR)), set()
    for n, setup in enumerate(setups, 1):
        for e in setup.iterchildren(*_HEADERS):
            part = package.part(document.rels[e.get(q("r:id"))].target)
            if part in done:
                continue
            done.add(part)
            label = "Header" if e.tag == _HEADERS[0] else "Footer"
            label += {"first": " of the first page", "even": " of even pages"}.get(e.get(q("w:type")), "")
            items += _part_items(package, part, label + (f", from section {n} on" if len(setups) > 1 else ""))
    for kind, label in (*_NOTES.items(), ("numbering", "numbering"), ("theme", "theme")):
        part = package.related(document, kind)
        if part is not None:
            items += _part_items(package, part, label.capitalize())
    names = _own_styles(package.need("styles").root, {name.lower() for name in ours})
    if names:
        items.append(f"Names of the template's own styles: {', '.join(names)}")
    fonts = _own_fonts([p.root for p in package.kept() if p.root is not None])
    if fonts:
        items.append(f"Names of fonts that do not come with Office: {', '.join(fonts)}")
    return items


# Built-in styles that have another name in the character style that Word adds to them.
_CHAR_STYLES = {"comment text", "comment subject", "macro text", "z-top of form", "z-bottom of form"}


def _own_styles(styles, ours: set) -> list[str]:
    found = []
    for name in (e.get(VAL, "") for e in styles.iterfind(f"{q('w:style')}/{q('w:name')}")):
        base = re.sub(r" Char\d*$", "", name).lower()  # Word adds "Heading 1 Char" and the like by itself
        if name.lower() not in WORD_STYLES | ours and base not in WORD_STYLES | _CHAR_STYLES:
            found.append(name)
    return found


def _own_fonts(roots: list) -> list[str]:
    names = []
    for e in (e for root in roots for e in root.iter()):
        for key, value in e.attrib.items():
            if e.tag == q("w:rFonts") and local_name(key) in ("ascii", "hAnsi", "cs", "eastAsia") or \
                    key in ("typeface", q("w:font")):
                names.append(value)
            elif key == "style" and "font-family" in value:
                names += re.findall(r"font-family:\s*[\"']?([^;\"']+)", value)
        if e.tag == q("w:font"):
            names.append(e.get(q("w:name"), ""))
        elif e.tag == q("w:altName"):
            names += e.get(VAL, "").split(",")
    names = dict.fromkeys(name.strip().lstrip("@") for name in names)
    return [n for n in names if n and not n.startswith("+") and n.lower() not in OFFICE_FONTS]


_VML = f"{{{_NS['v']}}}"
_HIDES = {"EMF", "WMF", "GIF", "TIFF", "BMP", "unknown"}  # formats that are copied as they are
_NEUTRAL_CODE = re.compile(r'\\\*\s*(mergeformat|charformat|arabic|roman|alphabetic|upper|lower|firstcap|caps|ordinal'
                           r'|cardtext|ordtext|hex)\b|\\[a-z@#*!&](?![a-z])'
                           r'|"?\b(_(toc|ref|hlk)\d+|bookmark\d+)\b"?', re.I)
_FORMAT_WORDS = re.compile(r"general|standard|am/pm|a/p|[dmyhse]+|\[(black|blue|cyan|green|magenta|red|white|yellow"
                           r"|colou?r ?\d+|[hms]+)\]", re.I)


def _is_picture(e) -> bool:
    if e.tag == q("a:blip"):
        return bool(e.get(q("r:embed")))
    return e.tag in (q("v:imagedata"), q("v:fill"), q("v:stroke")) and bool(e.get(q("r:id")) or e.get(q("o:relid")))


def _alternative(e) -> list[str]:
    """The texts that stand for a shape or picture: on the element itself in old shapes, and on its
    properties in new ones."""
    return [" ".join(e.get(name).split()) for name in ("descr", "title", "alt") if (e.get(name) or "").strip()]


def _describe(root) -> tuple[dict, dict]:
    """For each picture its alternative texts, and for each other shape with such texts the same."""
    pictures, shapes = {}, {}
    counts = {}
    for e in root.iter():
        if _is_picture(e):
            for frame in e.iterancestors(q("w:drawing")):
                counts[frame] = counts.get(frame, 0) + 1
    for e in root.iter():
        if local(e) in ("docPr", "cNvPr") or e.tag.startswith(_VML):
            shapes[e] = _alternative(e)
    for e in root.iter():
        if not _is_picture(e):
            continue
        holders = [e]
        owner = next((a for a in e.iterancestors() if local(a) in ("pic", "wsp", "sp") or a.tag.startswith(_VML)), None)
        if owner is not None:
            holders += [owner] if owner.tag.startswith(_VML) else \
                [c for c in owner.iter() if local(c) == "cNvPr" and next(
                    a for a in c.iterancestors() if local(a) in ("pic", "wsp", "sp")) is owner]
        frame = next(e.iterancestors(q("w:drawing")), None)
        if counts.get(frame) == 1:
            holders += frame.iter(q("wp:docPr"))
        pictures[e] = list(dict.fromkeys(text for h in holders for text in _alternative(h)))
        for h in holders:
            shapes[h] = []
    return pictures, {e: texts for e, texts in shapes.items() if texts}


def _part_items(package: Package, part: Part, label: str, at=None) -> list[str]:
    """Every text, picture, link, chart, diagram and field of a part and of the parts it shows,
    each with its place. The one place that decides what is listed."""
    items, paragraphs, tables, told = [], 0, [], set()
    pictures, shapes = _describe(part.root)
    codes = {f.first: f.code for f in fields(part.root)[0] if f.first is not None}

    def place(e, what: str = "") -> str:
        found, box = [label], next(e.iterancestors(BOX), None) is not None
        cells = list(e.iterancestors(TC))
        if cells:
            row, table = cells[-1].getparent(), next(cells[-1].iterancestors(TBL))
            if table not in tables:
                tables.append(table)
            found.append(f"table {tables.index(table) + 1}, row {list(table.iterchildren(TR)).index(row) + 1}, "
                         f"cell {list(row.iterchildren(TC)).index(cells[-1]) + 1}")
        elif not what and not box and paragraphs:
            found.append(f"paragraph {paragraphs}")
        return ", ".join([*found, *(["text box"] if box else []), *([what] if what else [])])

    def add(e, text: str, what: str = "") -> None:
        text = " ".join((text or "").split())
        if text:
            items.append(f"{place(e, what)}: {text}")

    for e in part.root.iter():
        if e is at:
            label, paragraphs, tables = "Text after the report", 0, []
        name = local(e)
        if e.tag == TBL and next(e.iterancestors(TBL), None) is None:
            tables.append(e)
        elif e.tag == P:
            text = paragraph_text(e)
            if text.strip() and next(e.iterancestors(TC, BOX), None) is None and e.getparent().tag == q("w:body"):
                paragraphs += 1
            add(e, text)
        elif e.tag == q("a:p"):
            add(e, "".join(t.text or "" for t in e.iter(q("a:t"))), "text in a drawing")
        elif e.tag in (q("w:tblCaption"), q("w:tblDescription")):
            add(e, e.get(VAL), "alternative text")
        elif e.tag == q("v:textpath"):
            add(e, e.get("string"), "watermark")
        elif e.tag == q("w:background"):
            add(e, f"colour {e.get(q('w:color'), 'auto')}", "background of the pages")
        elif e.tag == q("w:lvlText") and re.search(r"[^\W\d_]{2}", e.get(VAL, "")):
            add(e, e.get(VAL))
        elif e.tag == q("w:numFmt") and e.get(q("w:format")) and _has_words(e.get(q("w:format"))):
            add(e, e.get(q("w:format")), "format")
        elif name in ("chart", "relIds") and part.root is not e and _used_by(part, e):
            items += _chart_or_diagram(package, part, e, place(e))
        if e in pictures:
            add(e, _picture_item(package, part, e, pictures[e]), "picture")
        for text in dict.fromkeys(shapes.get(e, ())):
            add(e, text, "alternative text")
        rel = part.rels.get(e.get(q("r:id")))
        if rel is not None and rel.external:
            anchor = e.get(q("w:anchor"))
            add(e, unquote(rel.target) + (f"#{anchor}" if anchor else ""), "link")
        elif e.tag.startswith(_VML) and e.get("href"):
            add(e, unquote(e.get("href")), "link")
        if name in ("hyperlink", "hlinkClick", "hlinkHover", "hlinkMouseOver"):
            add(e, e.get(q("w:tooltip")) or e.get("tooltip"), "tip on a link")
        if e in codes and _says_something(codes[e]) and (label, codes[e]) not in told:
            told.add((label, codes[e]))
            add(e, unquote(codes[e]), "field code")
    return items


def _says_something(code: str) -> bool:
    """A field code with a name or a text in it. Only its own words and Word's bookmarks are plain."""
    return bool(re.search(r"\w", _NEUTRAL_CODE.sub("", re.sub(r"^\s*(=|\w+)", "", code))))


def _has_words(number_format: str) -> bool:
    return bool(re.search(r"[^\W\d_]", _FORMAT_WORDS.sub("", number_format)))


def _used_by(part: Part, e) -> list:
    """The parts that an element shows."""
    return [part.rels[v] for k, v in e.attrib.items() if _is_rel_id(k) and v in part.rels and not part.rels[v].external]


def _picture_item(package: Package, part: Part, e, texts: list) -> str:
    rel = part.rels[e.get(q("r:embed")) or e.get(q("r:id")) or e.get(q("o:relid"))]
    kind = picture_format(package.part(rel.target).data)
    found = [f"alternative text {', '.join(texts)}" if texts else "no alternative text, look at the picture itself"]
    if kind in _HIDES:
        found.append(f"its format ({kind}) can hold text and names that are not visible. If it comes from an old "
                     "report, replace it with a PNG picture")
    crops = [v for k, v in e.attrib.items() if k.startswith("crop")]
    crops += [v for x in e.getparent().iterchildren(q("a:srcRect")) for v in x.attrib.values()]
    if any(v.strip("0%f") for v in crops):
        found.append("cropped, and the part you do not see is still in the file")
    return "; ".join(found)


_LAYOUT_NAMES = ("name", "forName", "refForName", "presName", "styleLbl", "presStyleLbl", "ref", "uniqueId", "moveWith",
                 "defStyle", "loTypeId", "qsTypeId", "csTypeId", "minVer")


def _chart_or_diagram(package: Package, part: Part, e, where: str) -> list[str]:
    parts = [package.part(rel.target) for rel in _used_by(part, e)]
    if local(e) == "chart":
        (chart,) = parts
        values = sum(local(x) == "pt" and local(x.getparent()) not in ("strCache", "strLit") for x in chart.root.iter())
        texts, formats = [], []
        for x in chart.root.iter():
            if local(x) in ("v", "separator", "name", "pt") and not len(x):
                texts.append(x.text or "")
            formats += [x.text or ""] if local(x) == "formatCode" else [x.get("formatCode", "")]
        texts = [" ".join(t.split()) for t in texts]
        texts = [t for t in dict.fromkeys(texts) if t and not re.fullmatch(r"[-\d.,Ee+%]+", t)]
        found = [f"{where}, chart: it holds {values} values, which may be the old client's"
                 + (f", and these texts: {', '.join(texts)}" if texts else "")]
        found += [f"{where}, chart, number format: {f}" for f in dict.fromkeys(formats) if _has_words(f)]
        found += _part_items(package, chart, f"{where}, chart")
        shapes = package.related(chart, "chartUserShapes")
        return found + (_part_items(package, shapes, f"{where}, on the chart") if shapes else [])
    found = []
    # Word keeps a drawing of the diagram beside its data, with the same texts.
    parts += [package.part(rel.target) for p in parts for x in p.root.iter() if local(x) == "dataModelExt"
              for rel in [part.rels.get(x.get("relId"))] if rel is not None]
    for p in parts:
        found += _part_items(package, p, f"{where}, diagram")
        own = [e.get(name) for e in p.root.iter() for name in ("uniqueId", "loTypeId", "qsTypeId", "csTypeId")]
        if any(value and not value.startswith(_MICROSOFT) for value in own):
            names = dict.fromkeys(v for x in p.root.iter() if x.tag.startswith(_DIAGRAM)
                                  for k, v in x.attrib.items() if k in _LAYOUT_NAMES)
            names = [n for n in names if n and not n.startswith((_MICROSOFT, "http://schemas."))]
            found.append(f"{where}, diagram, names in a layout that is not Microsoft's: {', '.join(names)}")
    return list(dict.fromkeys(found)) or [f"{where}: a diagram without text"]


_DIAGRAM = "{http://schemas.openxmlformats.org/drawingml/2006/diagram}"
_MICROSOFT = "urn:microsoft.com/office/officeart/"
