"""The building blocks of the report: headings, text, lists, tables and links, in the company's look.

Everything is written as XML in front of one element of the template. All text goes through _clean
and _runs, so that it is cleaned and escaped in one place.
"""
import math
import re
from itertools import accumulate
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

from docx.document import Document as WordDocument
from docx.enum.text import WD_UNDERLINE
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import parse_xml
from docx.shared import RGBColor

from .brand import (HC_APPENDIX, HC_NOTE, HC_SEVERITY, HC_TABLE_HEADER, HC_TABLE_TEXT, Look, _level, _size, _stories,
                    _Styles)
from .clean import PPR, SECTPR, TBL, P, W, find, is_on, is_web_address, number, one_line, q

LINE = "C9D1DB"  # between the rows of a table
TOTAL_LINE = "6B7380"  # above a total row

SHORT_TABLE = 12  # rows; a table this short stays on one page
CELL_MARGIN = 100  # left and right, in twentieths of a point
CHARACTER = 0.62  # the width of a character for each point of its size, wide fonts and bold included
NARROW, WIDE, CAPITAL = 0.4, 0.95, 0.75  # the same for some characters, see _word_width
# Word can leave a thin white line between two header cells. It does when their edge, measured from the left
# edge of the page, is 12 twentieths of a point more than a multiple of 24, and not on a multiple (measured in Word).
GRID = 24
SHORT = 12  # characters: a value such as "On (files)" stays on one line where there is room
LINE_HEIGHT = 1.5  # of a table's text, in font sizes, with a part of the space between paragraphs
AFTER_TABLE = 160  # space before the text that follows a table, in twentieths of a point
FIELD_PLACEHOLDER = "Update this field to fill it in."

_ONE_ID = r"[A-Z]{3}-\d{3}(?![\w-])"
_ID = re.compile(rf"(?<![\w-]){_ONE_ID}")
_IDS = re.compile(rf"(?<![\w-]){_ONE_ID}(?:/{_ONE_ID})*")  # such as a pair, STG-001/STG-003
_EXTENSION = re.compile(r"\.[^\W_]")  # after an ID, it makes a file name
_APPENDIX = re.compile(r"(?<![\w-])Appendix [A-Z](?![\w-])")
_BREAK = re.compile(r"\s+|(?<=-)")  # where Word can start a new line
_PENDING = "?"  # starts the anchor of a link that finish() decides; no bookmark name can hold it


class Unlinked(str):
    """Text from the evidence. "STG-001" in it is part of a name, so it never becomes a link."""


def _clean(value) -> str:
    """The text of a value, ready for the report. None is empty."""
    if value is not None and (isinstance(value, bool) or not isinstance(value, (str, int, float))):
        raise TypeError(f"the report can hold text and numbers, not {value!r}")
    return one_line(value)


def _attribute(value: str) -> str:
    return escape(value, {'"': "&quot;"})


def _runs(value, bold: frozenset = frozenset(), links: bool = False, strong: bool = False, colour: str = "") -> str:
    """The text as runs. A check ID never breaks at its hyphen. It and "Appendix A" can become links,
    but not an ID in a path or a file name. The names in bold are matched as whole words, the longest
    first, in the text between these."""
    text = _clean(value)
    special = [(m.start(), m.end(), m[0]) for m in _APPENDIX.finditer(text)]  # start, end, what it links to
    for ids in _IDS.finditer(text):
        in_path = text[:ids.start()].endswith(("/", "\\", ".")) or _EXTENSION.match(text, ids.end())
        special += [(m.start(), m.end(), None if in_path else m[0])
                    for m in _ID.finditer(text, ids.start(), ids.end())]
    special.sort()
    spans = [(start, end, False, target) for start, end, target in special]  # the flag is for bold
    names = sorted(filter(None, map(_clean, bold)), key=len, reverse=True)
    links = links and not isinstance(value, Unlinked)
    if names:
        pattern = re.compile(rf"(?<![\w-])(?:{'|'.join(map(re.escape, names))})(?![\w-])")
        between = zip([0, *(end for _, end, _ in special)], [*(start for start, _, _ in special), len(text)])
        spans += [(m.start(), m.end(), True, None) for gap in between for m in pattern.finditer(text, *gap)]

    def run(part: str, is_bold: bool = False, keep_whole: bool = False) -> str:
        properties = "<w:b/><w:bCs/>" if is_bold or strong else ""
        properties += f'<w:color w:val="{colour}"/>' if colour else ""
        # Word's own element, not the character U+2011: the text then still reads as a plain hyphen.
        pieces = part.split("-") if keep_whole else [part]
        content = "<w:noBreakHyphen/>".join(f'<w:t xml:space="preserve">{escape(p)}</w:t>' for p in pieces)
        return f"<w:r>{f'<w:rPr>{properties}</w:rPr>' if properties else ''}{content}</w:r>"

    out, at = [], 0
    for start, end, is_bold, target in sorted(spans, key=lambda span: span[0]):
        if start > at:
            out.append(run(text[at:start]))
        piece = run(text[start:end], is_bold, keep_whole=not is_bold)
        if links and target:
            piece = f'<w:hyperlink w:anchor="{_PENDING}{target}" w:history="1">{piece}</w:hyperlink>'
        out.append(piece)
        at = end
    if at < len(text):
        out.append(run(text[at:]))
    return "".join(out)


def _paragraph(style: str, content: str, keep: bool = False, numbering: tuple | None = None,
               centre: bool = False, new_page: bool = False) -> str:
    properties = f'<w:pStyle w:val="{_attribute(style)}"/>' + ("<w:keepNext/>" if keep else "")
    properties += "<w:pageBreakBefore/>" if new_page else ""
    if numbering:
        properties += f'<w:numPr><w:ilvl w:val="{numbering[0]}"/><w:numId w:val="{numbering[1]}"/></w:numPr>'
    properties += '<w:jc w:val="center"/>' if centre else ""
    return f"<w:p><w:pPr>{properties}</w:pPr>{content}</w:p>"


def _word_width(word: str) -> float:
    """An estimate in font sizes, for the wider of the usual fonts."""
    return sum(NARROW if c in "fijlrtI.,:;'|!()[]/-" else WIDE if c in "mwMW@%" else CAPITAL if c.isupper()
               else CHARACTER for c in word)


def _room(needed: list[int], wanted: list[int], total: int) -> list[int]:
    """The minimum width of each column: all that it wants, or, when that is too much, as much as
    leaves the others what they want. So only the longest names break. All are multiples of GRID."""
    for most in range(total // GRID * GRID, -1, -GRID):
        found = [max(least, min(want, most)) for least, want in zip(needed, wanted)]
        if sum(found) <= total - 2 * GRID:  # the first and the last column lose up to one GRID each
            return found
    return needed


def _snapped(widths: list[int], minimum: list[int], left: int) -> list[int]:
    """The widths with the edges between columns on multiples of GRID from the left edge of the page.
    `left` is where the table starts."""
    total, edges = sum(widths), list(accumulate(widths))[:-1]
    if sum(minimum) > total - 2 * GRID:
        minimum = [GRID] * len(widths)

    def at_least(edge: int) -> int:
        return -(-(left + edge) // GRID) * GRID - left

    before, after = 0, total
    for i, edge in enumerate(edges):
        edges[i] = before = max(at_least(edge - GRID // 2), at_least(before + minimum[i]))
    for i in reversed(range(len(edges))):
        edges[i] = after = min(edges[i], (left + after - minimum[i + 1]) // GRID * GRID - left)
    return [end - start for start, end in zip([0, *edges], [*edges, total])]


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
        self.appendices = 0
        self.text_height = self._text_height()
        marks = [e for _, root in _stories(doc) for e in root.iter(q("w:bookmarkStart"))]
        self.names = {e.get(q("w:name"), "").lower() for e in marks}
        self.next_bookmark = max((number(e.get(q("w:id"))) for e in marks), default=0) + 1

    # ---------- text

    def heading(self, text, level: int, bookmark: str | None = None, new_page: bool = False) -> None:
        """A heading of level 1, 2 or 3. `bookmark` is the check ID of the finding it starts."""
        numbering = None
        if level <= 2 and self.look.heading_num is not None:
            numbering = (level - 1, self.look.heading_num)
        self._heading(self.styles.id_of(f"heading {level}"), text, bookmark, numbering=numbering, new_page=new_page)

    def appendix(self, text, bookmark: str | None = None) -> None:
        """A heading that the style letters. "Appendix A" in text and cells links to the first one."""
        name = f"Appendix {chr(ord('A') + self.appendices)}"
        key = name if bookmark is None else bookmark
        self._heading(self._style(HC_APPENDIX), text, key)
        self.bookmarks[name] = self.bookmarks[key]
        self.appendices += 1

    def _heading(self, style: str, text, key: str | None, **layout) -> None:
        content = _runs(text)
        if key is not None:
            content = self._bookmark(key, content)
        self._add(_paragraph(style, content, **layout))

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

    def numbered(self, items, bold: frozenset[str] = frozenset()) -> None:
        """A numbered list that starts at 1."""
        items = list(items)
        if not items:
            return
        use = self.styles.add_numbering([_level("decimal", "%1.", 454, 454)])
        style = self._style("Normal")
        for item in items:
            self._add(_paragraph(style, _runs(item, bold, links=True), numbering=(0, use)))

    def field(self, code: str) -> None:
        """A Word field, such as a table of contents. Word fills it in when the field is updated."""
        def char(kind: str) -> str:
            return f'<w:r><w:fldChar w:fldCharType="{kind}"/></w:r>'

        instruction = f'<w:r><w:instrText xml:space="preserve"> {escape(_clean(code))} </w:instrText></w:r>'
        content = char("begin") + instruction + char("separate") + _runs(FIELD_PLACEHOLDER)
        self._add(_paragraph(self._style("Normal"), content))
        # Word keeps this paragraph after a contents list. In the text it would go to a page of its own after a list
        # that fills its page. A frame in the corner of the page takes no room, also in a Word that shows its marks.
        self._add(f'<w:p><w:pPr><w:pStyle w:val="{_attribute(self._style("Normal"))}"/>'
                  '<w:framePr w:w="20" w:h="20" w:hRule="exact" w:wrap="around" w:vAnchor="page" w:hAnchor="page" '
                  'w:x="1" w:y="1"/><w:spacing w:before="0" w:after="0" w:line="20" w:lineRule="exact"/></w:pPr>'
                  f'{char("end")}</w:p>')

    def source_links(self, pairs, label: str = "") -> None:
        """One note with the titles of (title, address) pairs as links. Each address once: the case
        of the host and a slash at the end make no difference."""
        found, seen = [], set()
        for title, url in pairs:
            title = _clean(title).strip() or url
            if not is_web_address(url):
                raise ValueError(f"not a web address: {url!r}")
            parts = urlsplit(url)
            address = parts._replace(netloc=parts.netloc.lower(), path=parts.path.rstrip("/")).geturl()
            if address not in seen:
                found.append((title, url))
                seen.add(address)
        if not found:
            return
        links = [f'<w:hyperlink r:id="{self.doc.part.relate_to(url, RT.HYPERLINK, is_external=True)}" w:history="1">'
                 f"{_runs(title)}</w:hyperlink>" for title, url in found]
        note = self._add(_paragraph(self._style(HC_NOTE), _runs(label) + _runs("; ").join(links)))
        for link in note.iter(q("w:hyperlink")):
            self._look_like_a_link(link)

    # ---------- tables

    def table(self, headers, rows, weights, severity_col: int | None = None, center=(), total: bool = False, *,
              title: str, splits: bool = False) -> None:
        """A table as wide as the text. A cell is a value, or a list of values for several lines. In
        column `severity_col` a cell is Red, Amber, Green or empty. `title` is read by screen readers.
        With `splits`, also a short table may go on over the next page, with two rows or more on each."""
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
        minimum = _room(*self._minimum(headers, rows, severity_col), self.look.text_width)
        widths = _snapped(_widths(weights, minimum, self.look.text_width), minimum, self._left())
        styles = {name: self._style(name) for name in (HC_TABLE_TEXT, HC_TABLE_HEADER, HC_SEVERITY)}
        short = len(rows) <= SHORT_TABLE

        def lines(column: int, value) -> list:
            return value if isinstance(value, (list, tuple)) else [value]

        # A row may split when a cell takes more than half a page: Word cuts off a row that does not
        # fit on one, and a row that must stay whole can leave most of the page before it empty.
        fits = [max(1, int((width - 2 * CELL_MARGIN) / self._character_width())) for width in widths]  # in one line
        most = self.text_height / (self._size() * 20 * LINE_HEIGHT) / 2
        tall = [any(sum(max(1, math.ceil(len(_clean(line)) / fits[i])) for line in lines(i, value)) > most
                     for i, value in enumerate(values) if i != severity_col) for values in rows]
        # Word would move a table that is kept together as one, tall row and all.
        kept = set() if any(tall) else {0, len(rows) - 2} if splits else set(range(len(rows))) if short else set()

        def cell(column: int, content: str, fill: str = "", borders: str = "", middle: bool = False) -> str:
            properties = f'<w:tcW w:w="{widths[column]}" w:type="dxa"/>'
            properties += f"<w:tcBorders>{borders}</w:tcBorders>" if borders else ""
            properties += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
            properties += '<w:vAlign w:val="center"/>' if middle else ""
            return f"<w:tc><w:tcPr>{properties}</w:tcPr>{content}</w:tc>"

        def row(cells: list, header: bool = False, split: bool = False) -> str:
            properties = ("" if split else "<w:cantSplit/>") + ("<w:tblHeader/>" if header else "")
            return f"<w:tr><w:trPr>{properties}</w:trPr>{''.join(cells)}</w:tr>"

        # A white line stands below each coloured cell and between two of them. Word leaves a sliver of the page
        # at some of these joints, which shows beside any other colour. A thinner line is lost at some zoom levels.
        # Not at the sides, which make Word leave a gap between the cells. Nothing above a header, in the cells or
        # the table: any line there shows as a hairline (all measured in Word).
        def edges(header: bool = False) -> str:
            line = 'w:val="single" w:sz="8" w:space="0" w:color="FFFFFF"'
            top = 'w:val="nil"' if header else line
            return f"<w:top {top}/><w:bottom {line}/>"

        head = [cell(i, _paragraph(styles[HC_TABLE_HEADER], _runs(value, colour=self.look.accent_text),
                                   keep=short or splits or any(tall), centre=i in center or i == severity_col),
                     fill=self.look.accent, borders=edges(header=True), middle=True)
                for i, value in enumerate(headers)]
        out = [row(head, header=True)]
        for index, values in enumerate(rows):
            last = index == len(rows) - 1
            keep = index in kept and not last
            strong = total and last
            top = f'<w:top w:val="single" w:sz="12" w:space="0" w:color="{TOTAL_LINE}"/>' if strong else ""
            cells = []
            for i, value in enumerate(values):
                if i == severity_col and value:
                    label, fill, colour = severity[value]
                    content = _paragraph(styles[HC_SEVERITY], _runs(label, colour=colour), keep=keep)
                    cells.append(cell(i, content, fill=fill, borders=edges(),
                                      middle=not tall[index]))
                    continue
                content = "".join(_paragraph(styles[HC_TABLE_TEXT], _runs(line, links=True, strong=strong), keep=keep,
                                             centre=i in center) for line in lines(i, value) or [""])
                cells.append(cell(i, content, borders=top))
            out.append(row(cells, split=tall[index]))

        def line(side: str, shown: bool) -> str:
            if not shown:
                return f'<w:{side} w:val="nil"/>'
            return f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="{LINE}"/>'

        borders = "".join(line(side, side in ("bottom", "insideH"))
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

    def _minimum(self, headers: list, rows: list, severity_col: int | None) -> tuple[list[int], list[int]]:
        """Two widths for each column. What it needs, so that no word of its header, check ID or severity
        label breaks, and what it wants, so that no other word or short value breaks either. Estimated, as
        the font is the company's."""
        needed, wanted = [], []

        def width(words: set) -> int:
            longest = max(map(_word_width, words), default=1) * self._size() * 20 + 2 * CELL_MARGIN
            return math.ceil(longest / GRID) * GRID

        for i, header in enumerate(headers):
            words, others = set(_clean(header).split()), set()
            for row in rows:
                if i == severity_col:
                    words.update(_clean(self.look.severity[row[i]][0]).split() if row[i] else [])
                else:
                    for value in row[i] if isinstance(row[i], (list, tuple)) else [row[i]]:
                        text = _clean(value)
                        words.update(_ID.findall(text))
                        others.update([text] if len(text) <= SHORT else _BREAK.split(text))
            needed.append(width(words))
            wanted.append(width(words | others))
        return needed, wanted

    def _size(self) -> float:
        """The font size of the text in tables, in points."""
        return _size(self.styles, [], self.styles.named(HC_TABLE_TEXT))

    def _character_width(self) -> float:
        """An estimate for the text of a table, in twentieths of a point."""
        return self._size() * 20 * CHARACTER

    def _section(self):
        """The setup of the section that the report goes into."""
        element = self.at
        while element.tag != SECTPR:  # a section ends in its last paragraph, or at the end of the body
            own = find(element, "w:pPr/w:sectPr")
            element = own if own is not None else element.getnext()
        return element

    def _left(self) -> int:
        """Where the text, and so each table, starts, from the left edge of the page."""
        margins = find(self._section(), "w:pgMar")
        if margins is None:
            return 1440
        gutter = 0 if is_on(find(self.doc.settings.element, "w:gutterAtTop")) else number(margins.get(q("w:gutter")))
        return number(margins.get(q("w:left")), 1440) + gutter

    def _text_height(self) -> int:
        """Between its top and bottom margins."""
        element = self._section()
        size, margins = find(element, "w:pgSz"), find(element, "w:pgMar")
        height = 15840 if size is None else number(size.get(q("w:h")), 15840)
        for side in ("top", "bottom"):  # a negative margin is one that the header cannot push
            height -= 1440 if margins is None else abs(number(margins.get(q(f"w:{side}")), 1440))
        return height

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
            self._add(_paragraph(self._style("Normal"), "", keep=True), space=False)
        elif before.tag == q("w:p") and self.added and before is self.added[-1]:
            before.get_or_add_pPr().keepNext_val = True

    # ---------- the end

    def finish(self) -> None:
        """Turns check IDs and appendix names into links, now that all headings are known. What has
        no heading in the report stays plain text."""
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
        if last is not None and last.tag == TBL:
            if self.at.tag == P:  # the template's own text follows
                self._space_after_table(self.at)
            elif self.at.tag == q("w:sectPr"):
                self._add(_paragraph(self._style("Normal"), ""), space=False)

    def _space_after_table(self, paragraph) -> None:
        """Gives a paragraph that would touch a table some space, on the paragraph itself. A style
        that gives more keeps it, and a paragraph that starts a page needs none."""
        style = find(paragraph, "w:pPr/w:pStyle")
        style = self.styles.named("Normal") if style is None else self.styles.by_id.get(style.get(q("w:val")))
        nearest = [p for p in (paragraph.find(PPR), *self.styles.properties(style, PPR)) if p is not None]
        page_break = next((b for p in nearest if (b := find(p, "w:pageBreakBefore")) is not None), None)
        before = next((s.get(q("w:before")) for p in nearest
                       if (s := find(p, "w:spacing")) is not None and s.get(q("w:before")) is not None), None)
        if not is_on(page_break) and number(before) < AFTER_TABLE:
            paragraph.get_or_add_pPr().get_or_add_spacing().set(q("w:before"), str(AFTER_TABLE))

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

    def _add(self, xml: str, space: bool = True):
        end = xml.index(">")
        links = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
        element = parse_xml(f"{xml[:end]} {W} {links}{xml[end:]}")
        before = self.at.getprevious()
        self.at.addprevious(element)
        if space and element.tag == P and before is not None and before.tag == TBL:
            self._space_after_table(element)
        self.added.append(element)
        return element
