"""Adds to and changes a YAML file without rewriting it.

Writing the whole document again, even in ruamel.yaml round-trip mode, indents and wraps it anew
and moves comments. Here the parser only says where things are, and only those characters change.
"""
import json
import re

from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError
from ruamel.yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .model import yaml_parser

_PLAIN = re.compile(r"Red|Amber|Green|[A-Z]{3}-\d{3}")


_BROKEN = (YAMLError, DuplicateKeyError)


class CannotPatch(Exception):
    """A field is laid out in a way that cannot be changed without risk to the rest of the file."""

    def __init__(self, path: tuple):
        super().__init__("".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path).removeprefix("."))


def flow(value) -> str:
    """A value written on one line."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{k}: {flow(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(flow, value)) + "]"
    if isinstance(value, str) and _PLAIN.fullmatch(value):
        return value
    return json.dumps(value, ensure_ascii=False)


def _entry(key: str, value) -> list[str]:
    """`key: value` in block style. A basis and empty lists stay on one line."""
    if isinstance(value, dict) and value and key != "basis":
        return [f"{key}:", *(f"  {line}" for k, v in value.items() for line in _entry(k, v))]
    if isinstance(value, list) and value and isinstance(value[0], dict):
        return [f"{key}:", *(f"  {line}" for item in value for line in _item(item))]
    return [f"{key}: {flow(value)}"]


def _item(value: dict) -> list[str]:
    first, *rest = [line for k, v in value.items() for line in _entry(k, v)]
    return [f"- {first}", *(f"  {line}" for line in rest)]


def _is_flow(node) -> bool:
    return isinstance(node, (MappingNode, SequenceNode)) and bool(node.flow_style)


def _is_null(node) -> bool:
    return isinstance(node, ScalarNode) and node.tag.endswith(":null")


def _is_empty(node) -> bool:
    """Nothing written at all, as after "key:" or a lone "-". Its marks are at whatever comes next."""
    return _is_null(node) and not node.value


class Patch:
    """`data` follows every change, and after each one the text is checked to say the same."""

    def __init__(self, text: str):
        self.eol = "\r\n" if "\r\n" in text else "\n"
        self.original = text
        # Lines are added after the last one, so it must end. A block of text there gains a final newline.
        self.text = self.start = text if text.endswith("\n") else text + self.eol
        self.data = yaml_parser().load(self.text)

    def result(self) -> str:
        return self.original if self.text == self.start else self.text

    def _check(self, path: tuple) -> None:
        try:
            found = yaml_parser().load(self.text)
        except _BROKEN as e:
            raise CannotPatch(path) from e
        if found != self.data:
            raise CannotPatch(path)

    # Where things are

    def _find(self, path: tuple):
        """The parent node, the key node and the value node at `path`."""
        try:
            parent = key = None
            node = yaml_parser().compose(self.text)
            for part in path:
                parent = node
                if isinstance(node, MappingNode):
                    key, node = next((k, v) for k, v in node.value if k.value == part)
                else:
                    key, node = None, node.value[part]
            return parent, key, node
        except (*_BROKEN, StopIteration) as e:
            raise CannotPatch(path) from e

    def _get(self, path: tuple):
        data = self.data
        for part in path:
            data = data[part]
        return data

    def _line_start(self, index: int) -> int:
        return self.text.rfind("\n", 0, index) + 1

    def _line_end(self, index: int) -> int:
        end = self.text.find("\n", index)
        if end < 0:
            return len(self.text)
        return end - 1 if self.text[end - 1:end] == "\r" else end

    def _trimmed(self, index: int) -> int:
        return len(self.text[:index].rstrip())

    def _after_colon(self, key) -> int:
        colon = re.compile(r"[ \t]*:").match(self.text, key.end_mark.index)
        return colon.end() if colon else key.end_mark.index

    def _end(self, node) -> int:
        """Where the last thing written inside a node ends. A block node's own end mark is further on."""
        if isinstance(node, ScalarNode) or node.flow_style or not node.value:
            return node.end_mark.index
        if isinstance(node, MappingNode):
            key, value = node.value[-1]
            return self._after_colon(key) if _is_empty(value) else self._end(value)
        last = node.value[-1]
        if _is_empty(last):
            dash = rf"(?m)^ {{{node.start_mark.column}}}-(?=\s|$)"
            found = list(re.finditer(dash, self.text[:last.start_mark.index]))
            if found:
                return found[-1].end()
        return self._end(last)

    def _splice(self, start: int, end: int, new: str) -> None:
        self.text = self.text[:start] + new + self.text[end:]

    def _value_span(self, key, node) -> tuple[int, int, str]:
        """Where a value is, and what to put before a new one."""
        if _is_empty(node):
            colon = self._after_colon(key)
            return colon, colon, " "
        return node.start_mark.index, self._trimmed(self._end(node)), ""

    def _add_lines(self, after: int, column: int, lines: list[str]) -> None:
        """New lines below the line that ends at `after`, and below the comments that belong to it."""
        position = self._line_end(max(after - 1, 0))
        following = position
        while (start := self.text.find("\n", following) + 1) and start < len(self.text):
            following = self._line_end(start)
            line = self.text[start:following]
            if not line.strip():
                continue
            if not (line.lstrip().startswith("#") and len(line) - len(line.lstrip()) > column):
                break
            position = following
        self._splice(position, position, "".join(f"{self.eol}{' ' * column}{line}" for line in lines))

    # Changes

    def put(self, path: tuple, key: str, value) -> None:
        """Sets one value in the mapping at `path`, adding the key if it is not there."""
        mapping = self._get(path)
        if key not in mapping:
            self.add(path, {key: value})
        elif mapping[key] != value or type(mapping[key]) is not type(value):
            start, end, space = self._value_span(*self._find((*path, key))[1:])
            self._splice(start, end, space + flow(value))
            mapping[key] = value
            self._check((*path, key))

    def add(self, path: tuple, entries: dict, comments: dict | None = None) -> None:
        """New keys at the end of the mapping at `path`. `comments` go above their key."""
        comments = comments or {}
        blocks = [[*comments.get(k, []), *_entry(k, v)] for k, v in entries.items()]
        flows = [(comments.get(k, []), f"{k}: {flow(v)}") for k, v in entries.items()]
        self._extend(path, blocks, flows, dict(entries))

    def append(self, path: tuple, items: list[dict]) -> None:
        """New entries at the end of the list at `path`."""
        self._extend(path, [_item(i) for i in items], [([], flow(i)) for i in items], list(items))

    def _extend(self, path: tuple, blocks: list, flows: list, new) -> None:
        if not new:
            return
        parent, key, node = self._find(path)
        inside_flow = parent is not None and _is_flow(parent)
        empty = _is_null(node) or not node.value
        in_line = ", ".join(
            "".join(f"{self.eol}{line}{self.eol}" for line in above) + text for above, text in flows)
        if _is_flow(node) and (inside_flow or not empty):
            if empty:
                at = node.end_mark.index - 1
            elif isinstance(node, MappingNode) and _is_empty(node.value[-1][1]):
                # "evaluated: }" needs its null written before something can follow it.
                at = self._after_colon(node.value[-1][0])
                in_line = " null, " + in_line
            else:
                last = node.value[-1]
                at = self._end(last[1] if isinstance(node, MappingNode) else last)
                in_line = ", " + in_line
            self._splice(at, at, in_line)
        elif empty and inside_flow:
            start, end, space = self._value_span(key, node)
            brackets = "{}" if isinstance(new, dict) else "[]"
            self._splice(start, end, space + brackets[0] + in_line + brackets[1])
        elif empty:
            column = key.start_mark.column + 2
            if _is_flow(node):  # [] or {}: only the brackets go, a comment between them stays
                opening, closing = node.start_mark.index, node.end_mark.index - 1
                self._splice(closing, closing + 1, "")
                self._splice(opening, opening + 1, "")
                after = closing - 1
            else:
                start, after, _ = self._value_span(key, node)
                self._splice(start, after, "")
                after = start
            before = self.text[:after].rstrip(" ")
            self._splice(len(before), after, "")
            self._add_lines(len(before), column, [line for block in blocks for line in block])
        else:
            self._add_lines(self._trimmed(self._end(node)), node.start_mark.column,
                            [line for block in blocks for line in block])
        if path and self._get(path) is None:
            self._get(path[:-1])[path[-1]] = type(new)()
        target = self._get(path)
        target.update(new) if isinstance(new, dict) else target.extend(new)
        self._check((*path, next(iter(new))) if isinstance(new, dict) else path)

    def comment_above(self, path: tuple, comment: str) -> None:
        _, key, _ = self._find(path)
        start = self._line_start(key.start_mark.index)
        line = self.text[start:]
        indent = line[:len(line) - len(line.lstrip(" "))]
        self._splice(start, start, f"{indent}{comment}{self.eol}")
        self._check(path)

    def remove_comment_above(self, path: tuple, pattern: re.Pattern) -> None:
        """Removes matching lines from the comment above a key."""
        _, key, _ = self._find(path)
        start = self._line_start(key.start_mark.index)
        while start:
            previous = self._line_start(start - 1)
            line = self.text[previous:start].strip()
            if line and not line.startswith("#"):
                break
            if pattern.fullmatch(line):
                self._splice(previous, start, "")
            start = previous
        self._check(path)
