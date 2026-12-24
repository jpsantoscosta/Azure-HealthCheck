"""The company's look: opens its Word file, reads its colours, adds our styles and fills in its fields."""
import colorsys
import io
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote, unquote

from docx import Document
from docx.document import Document as WordDocument
from docx.image.exceptions import InvalidImageStreamError, UnexpectedEndOfFileError, UnrecognizedImageError
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import parse_xml
from docx.oxml.shape import CT_Inline
from docx.shared import Cm, Emu
from lxml import etree

from .clean import (P, PPR, RPR, SECTPR, T, TC, TEXT, VAL, W, Cleaned, clean, fields, find, is_on, is_true, kept_text,
                    local, node_text, number, one_line, own_nodes, parse, q)
from .model import Brand, InputError
from .pictures import clean_picture, picture_format

DEFAULT_TEMPLATE = Path(__file__).resolve().parent / "data" / "default-template.docx"
DEFAULT_ACCENT = "1F3A5F"
WHITE, DARK, GREY = "FFFFFF", "222B36", "5B6675"
SEVERITY = {"Red": "B3261E", "Amber": "F2B233", "Green": "3F7D4E"}

# Our own styles. Everything the report writes uses these or Word's built-in ones.
HC_COVER_TITLE = "HC Cover Title"
HC_COVER_SUBTITLE = "HC Cover Subtitle"
HC_COVER_DETAIL = "HC Cover Detail"  # date, version and author on the cover
HC_HEADING = "HC Heading"  # a heading without a number that is not in the contents
HC_APPENDIX = "HC Appendix"  # numbers itself: "Appendix A:"
HC_LABEL = "HC Label"  # "What we found" and the like
HC_TABLE_TEXT = "HC Table Text"
HC_TABLE_HEADER = "HC Table Header"
HC_SEVERITY = "HC Severity"
HC_CAPTION = "HC Caption"
HC_NOTE = "HC Note"
HC_STYLES = (HC_COVER_TITLE, HC_COVER_SUBTITLE, HC_COVER_DETAIL, HC_HEADING, HC_APPENDIX, HC_LABEL, HC_TABLE_TEXT,
             HC_TABLE_HEADER, HC_SEVERITY, HC_CAPTION, HC_NOTE)

TWIP = 635  # EMU in a twentieth of a point


@dataclass(frozen=True)
class Look:
    accent: str
    accent_text: str
    severity: dict[str, tuple[str, str, str]]  # label, fill, text colour
    text_width: int  # in twentieths of a point, as Word's table widths are
    # The numbering for level 1 and 2 headings, to set on each heading paragraph. None when the
    # template's headings number themselves. Not in the style, because that would also number
    # the headings on the company's own pages.
    heading_num: int | None = None


class Template(NamedTuple):
    doc: WordDocument
    look: Look
    kept: list[str]  # every piece of text that comes from the template
    at: object  # insert the report in front of this element: at.addprevious(...)
    has_marker: bool  # the template has {{report}}, and so its own cover


def open_template(brand: Brand) -> Template:
    cleaned = clean(brand.template or DEFAULT_TEMPLATE)
    kept = kept_text(cleaned, HC_STYLES)
    package = cleaned.package
    theme = package.related(package.document, "theme")
    styles = _Styles(package.need("styles").root, package.need("numbering").root)
    if brand.template is None and brand.accent:
        _recolour(brand.accent, theme.root, styles.root)
    text_width = _text_width(cleaned)
    accent = brand.accent or _heading_colour(styles, theme, package) or _theme_colour("accent1", theme, package) \
        or DEFAULT_ACCENT
    accent_text = brand.accent_text or readable_on(accent)
    severity = {}
    for name, default in SEVERITY.items():
        style = brand.severity[name]
        fill = style.colour or default
        severity[name] = (style.label or name, fill, readable_on(fill))
    heading_num = _add_styles(styles, accent, accent_text, text_width)
    index = cleaned.at.getparent().index(cleaned.at)
    doc = Document(io.BytesIO(package.save()))
    look = Look(accent, accent_text, severity, text_width, heading_num)
    return Template(doc, look, kept, doc.element.body[index], cleaned.has_marker)


def _text_width(cleaned: Cleaned) -> int:
    setup, settings = cleaned.section, cleaned.package.need("settings").root
    size, margins, columns = (find(setup, f"w:{name}") for name in ("pgSz", "pgMar", "cols"))
    width = number(size.get(q("w:w")), 12240)
    for side in ("left", "right"):
        width -= number(margins.get(q(f"w:{side}")), 1440)
    if not is_on(find(settings, "w:gutterAtTop")):
        width -= number(margins.get(q("w:gutter")))
    if columns is not None:
        own = [number(c.get(q("w:w"))) for c in columns.iterchildren(q("w:col"))]
        count = number(columns.get(q("w:num")), 1)
        if own and not is_true(columns.get(q("w:equalWidth"), "1")):
            width = min(own)
        elif count > 1:
            width = (width - (count - 1) * number(columns.get(q("w:space")), 720)) // count
    if width < 2835:
        raise cleaned.package.error("the page leaves less than 5 cm for the text. Check its size, margins and columns.")
    return width


# ---------- colours

def _luminance(colour: str) -> float:
    parts = [c / 255 for c in bytes.fromhex(colour)]
    r, g, b = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def readable_on(fill: str) -> str:
    """White or dark text, whichever has more contrast."""
    light = _luminance(fill) + 0.05
    return WHITE if 1.05 / light >= light / (_luminance(DARK) + 0.05) else DARK


def _usable(colour: str | None) -> str | None:
    """None for what cannot be an accent on a white page: no colour, automatic, or white and nearly white."""
    if not re.fullmatch(r"[0-9A-Fa-f]{6}", colour or "") or _luminance(colour) > 0.9:
        return None
    return colour.upper()


_THEME_NAMES = {"text1": "dk1", "background1": "lt1", "text2": "dk2", "background2": "lt2", "dark1": "dk1",
                "light1": "lt1", "dark2": "dk2", "light2": "lt2", "hyperlink": "hlink", "followedHyperlink": "folHlink"}
_MAPPED = {"text1": "t1", "background1": "bg1", "text2": "t2", "background2": "bg2", "hyperlink": "hyperlink",
           "followedHyperlink": "followedHyperlink", **{f"accent{n}": f"accent{n}" for n in range(1, 7)}}


def _theme_colour(name: str, theme, package, shade: str = "", tint: str = "") -> str | None:
    if theme is None:
        return None
    mapping = find(package.need("settings").root, "w:clrSchemeMapping")
    if mapping is not None and name in _MAPPED:
        name = mapping.get(q(f"w:{_MAPPED[name]}"), name)
    entry = next(theme.root.iter(q(f"a:{_THEME_NAMES.get(name, name)}")), None)
    if entry is None or not len(entry):
        return None
    colour = entry[0].get("lastClr") or entry[0].get("val") or ""
    if not re.fullmatch(r"[0-9A-Fa-f]{6}", colour):
        return None
    return _usable(_shaded(colour, shade, tint))


def _shaded(colour: str, shade: str, tint: str) -> str:
    """Word makes a theme colour darker or lighter by its lightness."""
    if not re.fullmatch(r"[0-9A-Fa-f]{1,2}", shade or tint):
        return colour
    h, light, s = colorsys.rgb_to_hls(*(c / 255 for c in bytes.fromhex(colour)))
    part = int(shade or tint, 16) / 255
    light = light * part if shade else light * part + 1 - part
    return "".join(f"{round(c * 255):02X}" for c in colorsys.hls_to_rgb(h, light, s))


def _heading_colour(styles: "_Styles", theme, package) -> str | None:
    for properties in styles.properties(styles.named("heading 1"), RPR):
        colour = find(properties, "w:color")
        if colour is not None:
            name = colour.get(q("w:themeColor"))
            found = name and _theme_colour(name, theme, package, colour.get(q("w:themeShade"), ""),
                                           colour.get(q("w:themeTint"), ""))
            return found if name and theme is not None else _usable(colour.get(VAL))
    return None


def _recolour(accent: str, theme, styles) -> None:
    """Our own template takes its colour from theme colour accent 1, so that the headings follow the brand."""
    next(theme.iter(q("a:accent1")))[0].set("val", accent)
    for e in styles.iter(q("w:color")):
        if e.get(q("w:themeColor")) == "accent1":
            e.set(VAL, accent)


# ---------- styles and numbering

class _Styles:
    """The styles and the numbering of a file, as XML."""

    def __init__(self, root, numbering=None):
        self.root, self.numbering = root, numbering
        self.by_id = {s.get(q("w:styleId")): s for s in root.iter(q("w:style"))}

    def named(self, name: str, kind: str = "paragraph"):
        """Word keeps the English name of a built-in style, whatever its language. Only the ID differs."""
        return next((s for s in self.root.iter(q("w:style")) if s.get(q("w:type"), "paragraph") == kind
                     and (label := find(s, "w:name")) is not None and label.get(VAL, "").lower() == name.lower()), None)

    def id_of(self, name: str, kind: str = "paragraph") -> str:
        return self.named(name, kind).get(q("w:styleId"))

    def chain(self, style) -> list:
        """A style and the styles it is based on."""
        found = []
        while style is not None and style not in found:
            found.append(style)
            base = find(style, "w:basedOn")
            style = self.by_id.get(base.get(VAL)) if base is not None else None
        return found

    def properties(self, style, tag: str) -> list:
        """The w:pPr or w:rPr that apply to a style, nearest first, the document defaults last."""
        default = "w:docDefaults/w:rPrDefault/w:rPr" if tag == RPR else "w:docDefaults/w:pPrDefault/w:pPr"
        found = [s.find(tag) for s in self.chain(style)] + [find(self.root, default)]
        return [p for p in found if p is not None]

    def add(self, name: str, content: str, base: str | None = "Normal", kind: str = "paragraph", ours: bool = False,
            after: str | None = None) -> None:
        """Adds a style, unless there is one with this name."""
        if self.named(name, kind) is not None:
            return
        if any(self.named(name, k) is not None for k in ("paragraph", "character", "table", "numbering")):
            raise InputError(f"The template has a style {name} that is not a {kind} style. Give it another name in "
                             "Word.")
        wanted = re.sub(r"\W", "", name if ours else name.title())
        style_id = next(i for i in (wanted, *(f"{wanted}{n}" for n in range(1, 1000))) if i not in self.by_id)
        based = f'<w:basedOn w:val="{self.id_of(base, kind)}"/>' if base else ""
        following = f'<w:next w:val="{self.id_of(after)}"/>' if after else ""
        custom = ' w:customStyle="1"' if ours else ""
        style = etree.fromstring(f'<w:style {W} w:type="{kind}"{custom} w:styleId="{style_id}"><w:name w:val="{name}"/>'
                                 f"{based}{following}<w:qFormat/>{content}</w:style>")
        self.root.append(style)
        self.by_id[style_id] = style

    def add_numbering(self, levels: list[str]) -> int:
        """Adds a numbering with these levels and returns its ID. Word wants all definitions before all uses."""
        def next_id(tag: str, name: str) -> int:
            return max((number(e.get(q(name))) for e in self.numbering.iterchildren(q(tag))), default=0) + 1

        definition, use = next_id("w:abstractNum", "w:abstractNumId"), next_id("w:num", "w:numId")
        content = "".join(f'<w:lvl w:ilvl="{n}"><w:start w:val="1"/>{level}</w:lvl>' for n, level in enumerate(levels))
        elements = [f'<w:abstractNum {W} w:abstractNumId="{definition}"><w:multiLevelType w:val="multilevel"/>{content}'
                    "</w:abstractNum>",
                    f'<w:num {W} w:numId="{use}"><w:abstractNumId w:val="{definition}"/></w:num>']
        for text, before in zip(elements, (("numPicBullet", "abstractNum"), ("numPicBullet", "abstractNum", "num"))):
            self.numbering.insert(sum(local(e) in before for e in self.numbering), etree.fromstring(text))
        return use


def _level(kind: str, text: str, left: int, hanging: int, extra: str = "") -> str:
    return (f'<w:numFmt w:val="{kind}"/>{extra}<w:lvlText w:val="{text}"/><w:lvlJc w:val="left"/>'
            f'<w:pPr><w:ind w:left="{left}" w:hanging="{hanging}"/></w:pPr>')


def _spacing(before: float, after: float, line: float = 1.0) -> str:
    return (f'<w:spacing w:before="{round(before * 20)}" w:after="{round(after * 20)}" w:line="{round(line * 240)}" '
            f'w:lineRule="auto"/>')


def _font(size: float | None = None, colour: str = "", bold: bool = False) -> str:
    return ("<w:rPr>" + ("<w:b/><w:bCs/>" if bold else "") + (f'<w:color w:val="{colour}"/>' if colour else "")
            + (f'<w:sz w:val="{round(size * 2)}"/><w:szCs w:val="{round(size * 2)}"/>' if size else "") + "</w:rPr>")


def _add_styles(styles: _Styles, accent: str, accent_text: str, text_width: int) -> int | None:
    """Adds the styles that the report needs and the template lacks. The template's own are not
    changed. Returns the numbering for headings, or None when the template numbers them."""
    keep = "<w:keepNext/><w:keepLines/>"
    if styles.named("Normal") is None:
        default = next((s for s in styles.root.iter(q("w:style")) if s.get(q("w:type")) == "paragraph"
                        and is_true(s.get(q("w:default"), "0"))), None)
        styles.add("Normal", "", None if default is None else find(default, "w:name").get(VAL))
        if default is None:
            styles.named("Normal").set(q("w:default"), "1")
    normal = _size(styles, [], styles.named("Normal"))
    small = min(9.5, normal)
    if styles.named("Normal Table", "table") is None:
        styles.add("Normal Table", '<w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar>'
                   '<w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/>'
                   '<w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/>'
                   "</w:tblCellMar></w:tblPr>", None, "table")
        styles.named("Normal Table", "table").set(q("w:default"), "1")
    borders = "".join(f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="auto"/>'
                      for side in ("top", "left", "bottom", "right", "insideH", "insideV"))
    styles.add("Table Grid", f"<w:tblPr><w:tblBorders>{borders}</w:tblBorders></w:tblPr>", "Normal Table", "table")
    for level, size, before, after in ((1, 20, 26, 10), (2, 14, 18, 6), (3, 11.5, 10, 3)):
        styles.add(f"heading {level}", f"<w:pPr>{keep}{_spacing(before, after)}"
                   f'<w:outlineLvl w:val="{level - 1}"/></w:pPr>{_font(size, accent, True)}', after="Normal")
    styles.add("Title", f"<w:pPr>{_spacing(0, 6)}</w:pPr>{_font(34, accent, True)}", after="Normal")
    styles.add("caption", f"<w:pPr>{_spacing(8, 4)}</w:pPr>{_font(small, GREY)}", after="Normal")
    if styles.named("List Bullet") is None:
        bullet = styles.add_numbering([_level("bullet", "&#8226;", 454, 227)])
        styles.add("List Bullet", f'<w:pPr><w:numPr><w:numId w:val="{bullet}"/></w:numPr>{_spacing(0, 4)}</w:pPr>')
    for level, before, left, text in ((1, 7, 0, 510), (2, 0, 510, 1190), (3, 0, 1190, 2040)):
        styles.add(f"toc {level}", f'<w:pPr><w:tabs><w:tab w:val="left" w:pos="{text}"/>'
                   f'<w:tab w:val="right" w:leader="dot" w:pos="{text_width}"/></w:tabs>{_spacing(before, 2)}'
                   f'<w:ind w:left="{left}"/></w:pPr>{_font(bold=level == 1)}', after="Normal")

    heading = styles.named("heading 1")
    numbers = [find(p, "w:numPr/w:numId") for p in styles.properties(heading, PPR)]
    numbered = next((n for n in numbers if n is not None), None)
    has_numbers = numbered is not None and numbered.get(VAL) != "0"
    heading_num = None if has_numbers else styles.add_numbering(
        [_level("decimal", "%1", 680, 680), _level("decimal", "%1.%2", 680, 680)])

    flat = '<w:ind w:left="0" w:right="0" w:firstLine="0"/>'
    own_start = flat if has_numbers else ""  # without its number, the heading needs no room for one
    styles.add(HC_COVER_TITLE, "", "Title", ours=True, after="Normal")
    subtitle = styles.named("Subtitle") is not None
    styles.add(HC_COVER_SUBTITLE, "" if subtitle else f"<w:pPr>{_spacing(0, 24)}</w:pPr>{_font(20)}",
               "Subtitle" if subtitle else "Normal", ours=True, after="Normal")
    styles.add(HC_COVER_DETAIL, f"<w:pPr>{_spacing(0, 3)}{flat}</w:pPr>{_font(colour=GREY)}", ours=True)
    styles.add(HC_HEADING, '<w:pPr><w:pageBreakBefore/><w:numPr><w:numId w:val="0"/></w:numPr>'
               f'{_spacing(0, 10)}{own_start}<w:outlineLvl w:val="9"/></w:pPr>', "heading 1", ours=True, after="Normal")
    if styles.named(HC_APPENDIX) is None:
        letters = styles.add_numbering([_level("upperLetter", "Appendix %1:", 0, 0, '<w:suff w:val="space"/>')])
        styles.add(HC_APPENDIX, f'<w:pPr><w:pageBreakBefore/><w:numPr><w:numId w:val="{letters}"/></w:numPr>'
                   f'{_spacing(0, 10)}{flat}<w:outlineLvl w:val="0"/></w:pPr>', "heading 1", ours=True, after="Normal")
    styles.add(HC_LABEL, f"<w:pPr>{keep}{_spacing(8, 2)}{flat}</w:pPr>{_font(None, accent, True)}", ours=True,
               after="Normal")
    # The space in a table cell comes from the paragraph: Word paints cell padding as a strip of
    # its own, and a hairline shows on screen.
    plain = f'{_spacing(3, 3)}{flat}<w:jc w:val="left"/>'
    styles.add(HC_TABLE_TEXT, f"<w:pPr>{plain}</w:pPr>{_font(small)}", ours=True)
    styles.add(HC_TABLE_HEADER, f"<w:pPr><w:keepNext/></w:pPr>{_font(None, accent_text, True)}", HC_TABLE_TEXT,
               ours=True)
    styles.add(HC_SEVERITY, f'<w:pPr><w:jc w:val="center"/></w:pPr>{_font(bold=True)}', HC_TABLE_TEXT, ours=True)
    styles.add(HC_CAPTION, "<w:pPr><w:keepNext/></w:pPr>", "caption", ours=True, after="Normal")
    styles.add(HC_NOTE, f"<w:pPr>{_spacing(8, 6)}{flat}</w:pPr>{_font(small, GREY)}", ours=True, after="Normal")
    return heading_num


def _size(styles: _Styles, nearer: list, style) -> float:
    """The font size in points: from the run, its paragraph's style or the document defaults."""
    for properties in (*nearer, *styles.properties(style, RPR)):
        size = find(properties, "w:sz") if properties is not None else None
        if size is not None:
            return number(size.get(VAL), 20) / 2
    return 10


# ---------- the fields a company can use

_TOKEN = re.compile(r"\{\{([^{}]*)\}\}")
# Word encodes the braces in the address of a link.
_LINK_TOKEN = re.compile(r"(?:\{|%7B){2}((?:(?!%7[BD])[^{}])*)(?:\}|%7D){2}", re.I)
# The attributes that a reader or a screen reader sees.
_ATTRIBUTES = ("string", "descr", "title", "alt", "tooltip", q("w:tooltip"))
_TABLE_TEXTS = (q("w:tblCaption"), q("w:tblDescription"))


def fill_tokens(doc: WordDocument, values: dict[str, str], logo: Path | None) -> None:
    """Fills in {{title}}, {{client}} and the others, wherever the template has them. Call it
    before the report goes in, so that text from the evidence is never read as a field."""
    stories = _stories(doc)
    found = []
    for part, root in stories:
        for e in root.iter():
            if e.tag == P:
                found += _TOKEN.findall("".join(map(node_text, own_nodes(e))))
            found += [t for name in _text_attributes(e) for t in _TOKEN.findall(e.get(name, ""))]
            found += [unquote(t) for t in _LINK_TOKEN.findall(e.get("href", ""))]
        found += [unquote(t) for rel in part.rels.values() if rel.is_external
                  for t in _LINK_TOKEN.findall(rel.target_ref)]
    known = {name.lower(): one_line(value) for name, value in values.items()}
    unknown = [f"{{{{{t}}}}}" for t in dict.fromkeys(found) if _name(t) not in {*known, "logo"}]
    if unknown:
        raise InputError(f"The template has fields that the builder does not know: {', '.join(unknown)}. Correct or "
                         f"remove them. The fields are {', '.join(f'{{{{{n}}}}}' for n in (*known, 'logo'))}.")
    _refuse_other_places(doc, stories)
    picture = None
    if "logo" in map(_name, found):
        if logo is None:
            raise InputError("The template has {{logo}}, but there is no logo. Give the picture in the brand file "
                             "(field logo), or remove {{logo}} from the template.")
        picture = _Logo(doc, Path(logo), known.get("consultancy", ""))

    def value(match) -> str:
        return known[_name(match[1])]

    def link_value(match) -> str:
        return quote(known[_name(unquote(match[1]))], safe="")

    for part, root in stories:
        for e in list(root.iter()):
            if e.tag == P:
                _fill_paragraph(e, known, picture, part)
            for name in _text_attributes(e):
                if _TOKEN.search(e.get(name, "")):
                    e.set(name, _TOKEN.sub(value, e.get(name)))
            if _LINK_TOKEN.search(e.get("href", "")):
                e.set("href", _LINK_TOKEN.sub(link_value, e.get("href")))
        for rel in part.rels.values():
            if rel.is_external and _LINK_TOKEN.search(rel.target_ref):
                rel._target = _LINK_TOKEN.sub(link_value, rel.target_ref)
        if not hasattr(part, "element"):  # python-docx keeps footnotes as bytes
            part._blob = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def _text_attributes(e) -> tuple:
    return (*_ATTRIBUTES, VAL) if e.tag in _TABLE_TEXTS else _ATTRIBUTES


_PLACES = {"chart": "a chart", "chartshapes": "a drawing on a chart", "diagramData": "a diagram",
           "diagramDrawing": "a diagram", "diagramLayout": "a diagram", "numbering": "the text of a numbering",
           "styles": "the name of a style", "theme": "the theme", "fontTable": "the name of a font",
           "settings": "the settings of the document"}


def _refuse_other_places(doc: WordDocument, stories: list) -> None:
    """Looks for fields where the builder does not fill them in, such as a chart. Nothing may
    reach a client with {{...}} in it."""
    places = []
    for part in doc.part.package.iter_parts():
        if not part.content_type.endswith("xml"):
            continue
        story = any(part is p for p, _ in stories)
        kind = re.sub(r"\+xml$", "", part.content_type).rsplit(".", 1)[-1]
        name = _PLACES.get(kind, "a part of the file that has no text")
        root = parse(part.blob)
        codes = {f.first: f.code for f in fields(root)[0] if f.first is not None}  # Word splits a code over runs
        for e in root.iter():
            texts = [v for k, v in e.attrib.items() if not story or k not in (*_text_attributes(e), "href")]
            if e.tag == q("a:p"):
                texts.append("".join(t.text or "" for t in e.iter(q("a:t"))))
            elif e in codes:
                texts = [codes[e]]
            elif not story or e.tag not in TEXT or next(e.iterancestors(P), None) is None:
                texts.append(e.text or "")
            where = name if not story else "a field code" if local(e) in ("instrText", "fldSimple") else "a drawing"
            places += [f"{m[0]} in {where}" for text in texts for m in _TOKEN.finditer(text)]
        if not story:
            places += [f"{{{{{unquote(m[1])}}}}} in a link in {name}" for r in part.rels.values() if r.is_external
                       for m in _LINK_TOKEN.finditer(r.target_ref)]
    if places:
        raise InputError(f"The template has {', '.join(dict.fromkeys(places))}, where it cannot be filled in. Put it "
                         "in the text or in a text box.")


def _stories(doc: WordDocument) -> list:
    """The parts that hold text, with their XML."""
    parts = [doc.part] + [r.target_part for r in doc.part.rels.values()
                          if r.reltype in (RT.HEADER, RT.FOOTER, RT.FOOTNOTES, RT.ENDNOTES)]
    return [(p, p.element if hasattr(p, "element") else parse(p.blob)) for p in dict.fromkeys(parts)]


def _name(token: str) -> str:
    return token.strip().lower()


def _fill_paragraph(p, values: dict, picture, part) -> None:
    nodes = own_nodes(p)
    text = "".join(map(node_text, nodes))
    matches = list(_TOKEN.finditer(text))
    if not matches:
        return
    spans, at = [], 0
    for node in nodes:
        spans.append((node, at, at + len(node_text(node))))
        at = spans[-1][2]
    touched = []
    for match in reversed(matches):  # from the end, so that the earlier places stay right
        name, first = _name(match[1]), True
        for node, start, end in spans:
            if end <= match.start() or start >= match.end():
                continue
            touched.append(node)
            if node.tag not in TEXT:
                continue
            old = node.text or ""
            before, after = old[:max(match.start() - start, 0)], old[match.end() - start:]
            if first and name == "logo":
                node.text = before
                rest = etree.SubElement(node.getparent(), T)
                rest.text = after
                node.addnext(rest)
                node.addnext(picture.drawing(part, node, p))
                touched.append(rest)
                rest.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            else:
                node.text = before + (values[name] if first else "") + after
            node.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            first = False
    for node in touched:
        run = node.getparent()
        if run is not None and node.tag in TEXT and not node.text:
            run.remove(node)
            if all(c.tag == RPR for c in run):
                run.getparent().remove(run)
    if not _TOKEN.sub("", text).strip():
        _drop_if_empty(p)


def _drop_if_empty(p) -> None:
    """A line that held only fields without a value goes, where Word can do without it."""
    if any(c.tag != PPR for c in p) or find(p, "w:pPr/w:sectPr") is not None:
        return
    before, after = p.getprevious(), p.getnext()
    neighbour = after is not None and after.tag == P or before is not None and before.tag == P
    ends = after is None and (before is None or before.tag != P)  # a cell or a header must end with a paragraph
    if neighbour and not ends:
        p.getparent().remove(p)


class _Logo:
    """The company's logo, as high as two lines of the text it stands in."""

    def __init__(self, doc: WordDocument, path: Path, company: str):
        self.styles = _Styles(doc.styles.element)
        self.name = f"{company} logo" if company else "Logo"
        try:
            data = clean_picture(path.read_bytes())
            if picture_format(data) not in ("PNG", "JPEG"):
                raise ValueError("another format")
            self.image = doc.part.package.get_or_add_image_part(io.BytesIO(data))
            self.ratio = self.image.image.px_width / self.image.image.px_height
        except OSError as e:
            raise InputError(f"{path}: the logo cannot be read ({e.strerror}).") from e
        except (UnrecognizedImageError, UnexpectedEndOfFileError, InvalidImageStreamError, struct.error, KeyError,
                IndexError, AttributeError, TypeError, ValueError, ZeroDivisionError) as e:
            raise InputError(f"{path}: the logo is not a PNG or JPEG picture, or it is damaged. Save it again as "
                             "PNG.") from e
        ids = [number(e.get("id")) for _, root in _stories(doc) for e in root.iter(q("wp:docPr"))]
        self.next_id = max(ids, default=0) + 1
        setup = [e for e in doc.element.body.iter(SECTPR)]
        widths = []
        for size, margins in ((find(s, "w:pgSz"), find(s, "w:pgMar")) for s in setup):
            if size is not None and margins is not None:
                sides = sum(number(margins.get(q(f"w:{side}")), 1440) for side in ("left", "right"))
                widths.append(number(size.get(q("w:w")), 12240) - sides)
        self.widest = min(widths) * TWIP

    def drawing(self, part, node, p):
        run = node.getparent()
        style = find(p, "w:pPr/w:pStyle")
        style = self.styles.by_id.get(style.get(VAL)) if style is not None else self.styles.named("Normal")
        height = _size(self.styles, [run.find(RPR)], style) * 2 * 20 * TWIP
        for properties in (p.find(PPR), *self.styles.properties(style, PPR)):
            spacing = find(properties, "w:spacing") if properties is not None else None
            if spacing is not None and spacing.get(q("w:line")):
                if spacing.get(q("w:lineRule")) == "exact":  # Word cuts off what is higher than the line
                    height = min(height, number(spacing.get(q("w:line")), 240) * TWIP)
                break
        width = self.widest
        cell = next(p.iterancestors(TC), None)
        measure = find(cell, "w:tcPr/w:tcW") if cell is not None else None
        if measure is not None and measure.get(q("w:type")) == "dxa" and number(measure.get(q("w:w"))) > 300:
            width = min(width, (number(measure.get(q("w:w"))) - 216) * TWIP)
        drawing = self.picture(part, min(height, width / self.ratio))
        run.append(drawing)
        return drawing

    def picture(self, part, height: float):
        """The logo as a drawing for a run in this part, with its height in EMU."""
        inline = CT_Inline.new_pic_inline(self.next_id, part.relate_to(self.image, RT.IMAGE), "Logo",
                                          Emu(int(height * self.ratio)), Emu(int(height)))
        inline.docPr.set("name", f"Object {self.next_id}")
        inline.docPr.set("descr", self.name)
        self.next_id += 1
        drawing = parse_xml(f"<w:drawing {W}/>")
        drawing.append(inline)
        return drawing


def cover_logo(doc: WordDocument, path: Path, company: str):
    """The logo for our own cover, as a drawing: as large as fits in 5 by 2.5 cm."""
    logo = _Logo(doc, path, company)
    return logo.picture(doc.part, min(Cm(2.5), Cm(5) / logo.ratio))
