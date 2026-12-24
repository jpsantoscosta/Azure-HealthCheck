"""The building blocks of the report: headings, text, lists, tables and links, in the company's look.

Everything is written as XML in front of one element of the template. All text goes through _clean
and _runs, so that it is cleaned and escaped in one place.
"""
import re
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

from docx.document import Document as WordDocument
from docx.enum.text import WD_UNDERLINE
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import parse_xml
from docx.shared import RGBColor

from .brand import (HC_APPENDIX, HC_NOTE, HC_SEVERITY, HC_TABLE_HEADER, HC_TABLE_TEXT, Look, _level, _size, _stories,
                    _Styles)
from .clean import W, number, q

LINE = "C9D1DB"  # between the rows of a table
TOTAL_LINE = "6B7380"  # above a total row

SHORT_TABLE = 12  # rows; a table this short stays on one page
CELL_MARGIN = 100  # left and right, in twentieths of a point
CHARACTER = 0.62  # the width of a character for each point of its size, wide fonts and bold included
FIELD_PLACEHOLDER = "Update this field to fill it in."

_ID = re.compile(r"(?<![\w-])[A-Z]{3}-\d{3}(?![\w-])")
_BREAKS = re.compile("[\t\n\x0b\x0c\r\x85\u2028\u2029]+")
_FORBIDDEN = re.compile("[^\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_PENDING = "?"  # starts the anchor of a link that finish() decides; no bookmark name can hold it


def _clean(value) -> str:
    """One line of text, without the characters that XML does not allow."""
    return "" if value is None else _FORBIDDEN.sub("", _BREAKS.sub(" ", str(value)))


def _attribute(value: str) -> str:
    return escape(value, {'"': "&quot;"})


def _runs(value, bold: frozenset = frozenset(), links: bool = False, strong: bool = False, colour: str = "") -> str:
    """The text as runs. A check ID never breaks at its hyphen and can become a link to its finding.
    The names in bold are matched as whole words, the longest first, and never inside an ID."""
    text = _clean(value)
    spans = [(m.start(), m.end(), True) for m in _ID.finditer(text)]
    names = sorted(filter(None, map(_clean, bold)), key=len, reverse=True)
    if names:
        pattern = rf"(?<![\w-])(?:{'|'.join(map(re.escape, names))})(?![\w-])"
        spans += [(m.start(), m.end(), False) for m in re.finditer(pattern, text)
                  if not any(m.start() < end and start < m.end() for start, end, _ in spans)]

    def run(part: str, is_bold: bool = False, is_id: bool = False) -> str:
        properties = "<w:b/><w:bCs/>" if is_bold or strong else ""
        properties += f'<w:color w:val="{colour}"/>' if colour else ""
        # Word's own element, not the character U+2011: the text then still reads as a plain hyphen.
        pieces = part.split("-") if is_id else [part]
        content = "<w:noBreakHyphen/>".join(f'<w:t xml:space="preserve">{escape(p)}</w:t>' for p in pieces)
        return f"<w:r>{f'<w:rPr>{properties}</w:rPr>' if properties else ''}{content}</w:r>"

    out, at = [], 0
    for start, end, is_id in sorted(spans):
        if start > at:
            out.append(run(text[at:start]))
        part = text[start:end]
        if not is_id:
            out.append(run(part, is_bold=True))
        elif links:
            out.append(f'<w:hyperlink w:anchor="{_PENDING}{part}" w:history="1">{run(part, is_id=True)}</w:hyperlink>')
        else:
            out.append(run(part, is_id=True))
        at = end
    if at < len(text):
        out.append(run(text[at:]))
    return "".join(out)


def _paragraph(style: str, content: str, keep: bool = False, numbering: tuple | None = None,
               centre: bool = False) -> str:
    properties = f'<w:pStyle w:val="{_attribute(style)}"/>' + ("<w:keepNext/>" if keep else "")
    if numbering:
        properties += f'<w:numPr><w:ilvl w:val="{numbering[0]}"/><w:numId w:val="{numbering[1]}"/></w:numPr>'
    properties += '<w:jc w:val="center"/>' if centre else ""
    return f"<w:p><w:pPr>{properties}</w:pPr>{content}</w:p>"


def _widths(weights, minimum: list[int], total: int) -> list[int]:
    """The weights scaled to the total, no column narrower than its minimum, without a rounding gap."""
    if sum(minimum) > total:  # no room for all of them, so each gives up the same share
        weights, minimum = minimum, [0] * len(minimum)
    fixed = {}
    while True:
        free = [i for i in range(len(weights)) if i not in fixed]
        room, parts = total - sum(fixed.values()), sum(weights[i] for i in free)
        narrow = {i: minimum[i] for i in free if room * weights[i] / parts < minimum[i]}
        if not narrow:
            break
        fixed.update(narrow)
    done, before = 0, 0
    for i in free:  # rounding the running sum leaves nothing over
        done += weights[i]
        after = round(room * done / parts)
        fixed[i], before = after - before, after
    return [fixed[i] for i in range(len(weights))]


class Writer:
    """Puts the report into the document, in front of the element `at`. Call finish() at the end."""

    def __init__(self, doc: WordDocument, look: Look, at):
        self.doc, self.look, self.at = doc, look, at
        self.styles = _Styles(doc.styles.element, doc.part.numbering_part.element)
        self.added = []  # our own elements, so that finish() leaves the template's alone
        self.bookmarks = {}  # our key, such as a check ID, to the name of the bookmark in the file
        marks = [e for _, root in _stories(doc) for e in root.iter(q("w:bookmarkStart"))]
        self.names = {e.get(q("w:name"), "").lower() for e in marks}
        self.next_bookmark = max((number(e.get(q("w:id"))) for e in marks), default=0) + 1

    # ---------- text

    def heading(self, text, level: int, bookmark: str | None = None) -> None:
        """A heading of level 1, 2 or 3. `bookmark` is the check ID of the finding it starts."""
        numbering = None
        if level <= 2 and self.look.heading_num is not None:
            numbering = (level - 1, self.look.heading_num)
        self._heading(self.styles.id_of(f"heading {level}"), text, bookmark, numbering)

    def appendix(self, text, bookmark: str | None = None) -> None:
        self._heading(self._style(HC_APPENDIX), text, bookmark, None)

    def _heading(self, style: str, text, key: str | None, numbering: tuple | None) -> None:
        content = _runs(text)
        if key is not None:
            content = self._bookmark(key, content)
        self._add(_paragraph(style, content, numbering=numbering))

    def _bookmark(self, key: str, content: str) -> str:
        if key in self.bookmarks:
            raise ValueError(f"the bookmark {key} is used twice")
        wanted = "hc_" + re.sub(r"[^A-Za-z0-9_]", "_", key)
        name, n = wanted[:40], 1
        while name.lower() in self.names:
            n += 1
            name = f"{wanted[:39 - len(str(n))]}_{n}"
        self.names.add(name.lower())
        self.bookmarks[key] = name
        mark, self.next_bookmark = self.next_bookmark, self.next_bookmark + 1
        return f'<w:bookmarkStart w:id="{mark}" w:name="{name}"/>{content}<w:bookmarkEnd w:id="{mark}"/>'

    def text(self, text, style: str = "Normal", bold: frozenset[str] = frozenset()) -> None:
        """A paragraph. Check IDs become links to their findings and the names in `bold` go bold."""
        self._add(_paragraph(self._style(style), _runs(text, bold, links=True)))

    def numbered(self, items) -> None:
        """A numbered list that starts at 1."""
        items = list(items)
        if not items:
            return
        use = self.styles.add_numbering([_level("decimal", "%1.", 454, 454)])
        style = self._style("Normal")
        for item in items:
            self._add(_paragraph(style, _runs(item, links=True), numbering=(0, use)))

    def field(self, code: str) -> None:
        """A Word field, such as a table of contents. Word fills it in when the field is updated."""
        def char(kind: str) -> str:
            return f'<w:r><w:fldChar w:fldCharType="{kind}"/></w:r>'

        instruction = f'<w:r><w:instrText xml:space="preserve"> {escape(_clean(code))} </w:instrText></w:r>'
        content = char("begin") + instruction + char("separate") + _runs(FIELD_PLACEHOLDER) + char("end")
        self._add(_paragraph(self._style("Normal"), content))

    def source_links(self, pairs, label: str = "") -> None:
        """One note with the titles of (title, address) pairs as links. Each title and address once."""
        found, seen = [], set()
        for title, url in pairs:
            title = _clean(title).strip() or url
            parts = urlsplit(url)
            if parts.scheme not in ("http", "https") or not parts.netloc or not url.isprintable() or " " in url:
                raise ValueError(f"not a web address: {url!r}")
            keys = {("title", title.casefold()), ("url", url)}
            if not keys & seen:
                found.append((title, url))
            seen |= keys
        if not found:
            return
        links = [f'<w:hyperlink r:id="{self.doc.part.relate_to(url, RT.HYPERLINK, is_external=True)}" w:history="1">'
                 f"{_runs(title)}</w:hyperlink>" for title, url in found]
        note = self._add(_paragraph(self._style(HC_NOTE), _runs(label) + _runs("; ").join(links)))
        for link in note.iter(q("w:hyperlink")):
            self._look_like_a_link(link)

    # ---------- tables

    def table(self, headers, rows, weights, severity_col: int | None = None, center=(), total: bool = False, *,
              title: str) -> None:
        """A table as wide as the text. A cell is a value, or a list of values for several lines. In
        column `severity_col` a cell is Red, Amber, Green or empty. `title` is read by screen readers."""
        headers, rows = list(headers), [list(row) for row in rows]
        if not rows:
            raise ValueError(f"the table {title} has no rows")
        if len(weights) != len(headers) or min(weights) <= 0 or any(len(row) != len(headers) for row in rows):
            raise ValueError(f"the table {title} has rows or weights that do not match its headers")
        severity = self.look.severity
        if severity_col is not None:
            for row in rows:
                if row[severity_col] not in (None, "", *severity):
                    raise ValueError(f"the table {title} has the unknown severity {row[severity_col]!r}")
        widths = _widths(weights, self._minimum(headers, rows, severity_col), self.look.text_width)
        styles = {name: self._style(name) for name in (HC_TABLE_TEXT, HC_TABLE_HEADER, HC_SEVERITY)}
        short = len(rows) <= SHORT_TABLE

        def cell(column: int, content: str, fill: str = "", borders: str = "", middle: bool = False) -> str:
            properties = f'<w:tcW w:w="{widths[column]}" w:type="dxa"/>'
            properties += f"<w:tcBorders>{borders}</w:tcBorders>" if borders else ""
            properties += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
            properties += '<w:vAlign w:val="center"/>' if middle else ""
            return f"<w:tc><w:tcPr>{properties}</w:tcPr>{content}</w:tc>"

        def row(cells: list, header: bool = False) -> str:
            properties = "<w:cantSplit/>" + ("<w:tblHeader/>" if header else "")
            return f"<w:tr><w:trPr>{properties}</w:trPr>{''.join(cells)}</w:tr>"

        head = [cell(i, _paragraph(styles[HC_TABLE_HEADER], _runs(value, colour=self.look.accent_text), keep=short,
                                   centre=i in center), fill=self.look.accent, middle=True)
                for i, value in enumerate(headers)]
        out = [row(head, header=True)]
        for index, values in enumerate(rows):
            last = index == len(rows) - 1
            keep = short and not last
            strong = total and last
            top = f'<w:top w:val="single" w:sz="12" w:space="0" w:color="{TOTAL_LINE}"/>' if strong else ""
            cells = []
            for i, value in enumerate(values):
                if i == severity_col and value:
                    label, fill, colour = severity[value]
                    edges = "".join(f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{fill}"/>'
                                    for side in ("top", "bottom"))
                    content = _paragraph(styles[HC_SEVERITY], _runs(label, colour=colour), keep=keep)
                    cells.append(cell(i, content, fill=fill, borders=edges, middle=True))
                    continue
                lines = value if isinstance(value, (list, tuple)) else [value]
                content = "".join(_paragraph(styles[HC_TABLE_TEXT], _runs(line, links=True, strong=strong), keep=keep,
                                             centre=i in center) for line in lines or [""])
                cells.append(cell(i, content, borders=top, middle=i in center))
            out.append(row(cells))

        def line(side: str, shown: bool) -> str:
            if not shown:
                return f'<w:{side} w:val="nil"/>'
            return f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{LINE}"/>'

        borders = "".join(line(side, side in ("top", "bottom", "insideH"))
                          for side in ("top", "left", "bottom", "right", "insideH", "insideV"))
        margins = "".join(f'<w:{side} w:w="{width}" w:type="dxa"/>'
                          for side, width in (("top", 0), ("left", CELL_MARGIN), ("bottom", 0), ("right", CELL_MARGIN)))
        properties = (f'<w:tblW w:w="{self.look.text_width}" w:type="dxa"/>'
                      f'<w:tblInd w:w="{self._indent()}" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders>'
                      f'<w:tblLayout w:type="fixed"/><w:tblCellMar>{margins}</w:tblCellMar>'
                      '<w:tblLook w:val="0020" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" '
                      f'w:noHBand="1" w:noVBand="1"/><w:tblCaption w:val="{_attribute(_clean(title))}"/>')
        grid = "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)
        self._before_table()
        self._add(f"<w:tbl><w:tblPr>{properties}</w:tblPr><w:tblGrid>{grid}</w:tblGrid>{''.join(out)}</w:tbl>")

    def _minimum(self, headers: list, rows: list, severity_col: int | None) -> list[int]:
        """The width each column needs for the longest word of its header, for a check ID and for a
        severity label, so that none of these breaks. Estimated, as the font is the company's."""
        size = _size(self.styles, [], self.styles.named(HC_TABLE_TEXT))
        found = []
        for i, header in enumerate(headers):
            words = _clean(header).split()
            for row in rows:
                if i == severity_col:
                    words += _clean(self.look.severity[row[i]][0]).split() if row[i] else []
                else:
                    for value in row[i] if isinstance(row[i], (list, tuple)) else [row[i]]:
                        words += _ID.findall(_clean(value))
            longest = max(map(len, words), default=1)
            found.append(round(longest * size * 20 * CHARACTER) + 2 * CELL_MARGIN)
        return found

    def _indent(self) -> int:
        """Up to Word 2010, a table's indent is measured to its text, and since then to its edge."""
        settings = self.doc.settings.element
        newer = any(e.get(q("w:name")) == "compatibilityMode" and number(e.get(q("w:val"))) >= 15
                    for e in settings.iter(q("w:compatSetting")))
        return 0 if newer else CELL_MARGIN

    def _before_table(self) -> None:
        """Word joins two tables that touch. Otherwise, the text before a table stays with it."""
        before = self.at.getprevious()
        if before is None:
            return
        if before.tag == q("w:tbl"):
            self._add(_paragraph(self._style("Normal"), "", keep=True))
        elif before.tag == q("w:p") and self.added and before is self.added[-1]:
            before.get_or_add_pPr().keepNext_val = True

    # ---------- the end

    def finish(self) -> None:
        """Turns the check IDs into links, now that all findings are known. An ID without a finding
        in the report stays plain text."""
        for element in self.added:
            for link in list(element.iter(q("w:hyperlink"))):
                anchor = link.get(q("w:anchor"), "")
                if not anchor.startswith(_PENDING):
                    continue
                name = self.bookmarks.get(anchor[len(_PENDING):])
                if name:
                    link.set(q("w:anchor"), name)
                    self._look_like_a_link(link)
                else:
                    for run in list(link):
                        link.addprevious(run)
                    link.getparent().remove(link)
        last = self.at.getprevious()
        if self.at.tag == q("w:sectPr") and last is not None and last.tag == q("w:tbl"):
            self._add(_paragraph(self._style("Normal"), ""))

    def _look_like_a_link(self, link) -> None:
        """The template's style for links, or else the accent colour and a line under the text."""
        style = self.styles.named("Hyperlink", "character")
        for run in link.iter(q("w:r")):
            properties = run.get_or_add_rPr()
            if style is not None:
                properties.style = style.get(q("w:styleId"))
            else:
                properties.get_or_add_color().val = RGBColor.from_string(self.look.accent)
                properties.u_val = WD_UNDERLINE.SINGLE

    # ---------- helpers

    def _style(self, name: str) -> str:
        style = self.styles.named(name)
        if style is None:
            raise ValueError(f"the document has no paragraph style {name}")
        return style.get(q("w:styleId"))

    def _add(self, xml: str):
        end = xml.index(">")
        links = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
        element = parse_xml(f"{xml[:end]} {W} {links}{xml[end:]}")
        self.at.addprevious(element)
        self.added.append(element)
        return element
