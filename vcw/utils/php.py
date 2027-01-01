import re
from dataclasses import dataclass
from typing import Iterator, Optional, Union

NOT_LITERAL = object()
_UNKNOWN_KEY = "\0?"  # an array entry whose key is not a literal: it could be any key at that level
_OPEN = re.compile(r"<\?(?:php\b|=)?", re.I)
_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<close>\?>)
  | (?P<comment>(?://|\#(?!\[))(?:(?!\?>)[^\n])*|/\*.*?\*/)
  | (?P<heredoc><<<)
  | (?P<sq>'(?:[^'\\]|\\.)*')
  | (?P<dq>"(?:[^"\\]|\\.)*")
  | (?P<var>\$[A-Za-z_][A-Za-z0-9_]*)
  | (?P<name>\\?[A-Za-z_][A-Za-z0-9_\\]*)
  | (?P<num>[0-9][0-9_.xXa-fA-F]*)
  | (?P<arrow>=>)
  | (?P<compound>\.=|\+=|-=|\*\*=|\*=|/=|%=|\?\?=|&=|\|=|\^=|<<=|>>=)
  | (?P<op>\#\[|===|!==|==|!=|<=>|<=|>=|::|->|\?\?|\.\.\.|[-+*/.%&|^!~<>?:=,;()\[\]{}@$`])
""", re.X | re.S)
_DQ_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "e": "\x1b", "f": "\f", "\\": "\\", "$": "$", '"': '"'}
_DQ_NUMERIC = re.compile(r"(?<!\\)(?:\\\\)*\\(?:x[0-9A-Fa-f]|[0-7]|u\{)")
_VALUE_END = (",", ";", ")", "]")


class PHPSyntax(Exception):
    pass


Tok = tuple[str, str]  # (kind, text)


def tokens(text: str) -> list[Tok]:
    out: list[Tok] = []
    pos = 0
    while True:
        m = _OPEN.search(text, pos)
        if not m:
            return out
        pos = m.end()
        while pos < len(text):
            t = _TOKEN.match(text, pos)
            if not t:
                raise PHPSyntax(f"unexpected character {text[pos]!r}")
            pos = t.end()
            kind = t.lastgroup or ""  # never empty: every alternative of _TOKEN is a named group
            if kind == "heredoc":
                raise PHPSyntax("heredoc / nowdoc strings are not supported")
            if kind == "close":
                break
            if kind not in ("ws", "comment"):
                out.append((kind, t.group()))
        out.append(("op", ";"))


def _string(tok: Tok) -> object:
    kind, text = tok
    body = text[1:-1]
    if kind == "sq":
        return re.sub(r"\\([\\'])", r"\1", body)
    if re.search(r"(?<!\\)(?:\\\\)*\$", body) or _DQ_NUMERIC.search(body):
        return NOT_LITERAL  # interpolation, or an escape this reader does not decode
    return re.sub(r"\\(.)", lambda m: _DQ_ESCAPES.get(m.group(1), "\\" + m.group(1)), body)


class _Parser:
    def __init__(self, toks: list[Tok]):
        self.toks, self.i = toks, 0

    def peek(self, k: int = 0) -> Tok:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else ("eof", "")

    def take(self) -> Tok:
        tok = self.peek()
        self.i += 1
        return tok

    def literal(self, end: tuple[str, ...] = _VALUE_END) -> object:
        start = self.i
        value = self._atom()
        if self.i == start or self.peek()[1] not in end:
            self._skip_expression(end)
            return NOT_LITERAL
        return value

    def _atom(self) -> object:
        kind, text = self.peek()
        if kind in ("sq", "dq"):
            self.take()
            return _string((kind, text))
        if kind == "num":
            self.take()
            return ("number", text)
        if kind == "name" and text.lower() == "array" and self.peek(1)[1] == "(":
            self.take()
            return self._array(")")
        if text == "[":
            return self._array("]")
        if kind == "name" and self.peek(1)[1] != "(":
            self.take()
            return ("word", text)  # true / false / null / a constant: not a string
        return NOT_LITERAL

    def _array(self, close: str) -> dict:
        self.take()
        result: dict = {}
        index = 0
        while self.peek()[1] != close:
            if self.peek()[0] == "eof":
                raise PHPSyntax("unterminated array")
            first = self.literal((",", close, "=>"))
            if self.peek()[1] == "=>":
                self.take()
                name, value = _key_text(first), self.literal((",", close))
            else:
                name, value = (str(index) if first is not NOT_LITERAL else None), first  # NOT_LITERAL: a spread?
            if name is None:
                name, value = _UNKNOWN_KEY, NOT_LITERAL
            elif name.isdigit():
                index = int(name) + 1
            result.setdefault(name, []).append(value)
            if self.peek()[1] == ",":
                self.take()
            elif self.peek()[1] != close:
                raise PHPSyntax("unexpected token in an array")
        self.take()
        return result

    def _skip_expression(self, end: tuple[str, ...]) -> None:
        depth = 0
        while self.peek()[0] != "eof":
            text = self.peek()[1]
            if depth == 0 and (text in end or text == ";"):
                return
            depth += text in ("(", "[", "{", "#[")
            depth -= text in (")", "]", "}")
            if depth < 0:
                return
            self.take()


def _key_text(key: object) -> Optional[str]:
    if isinstance(key, str):
        return key
    if isinstance(key, tuple) and key[0] == "number" and key[1].isdigit():
        return str(int(key[1]))
    return None


def _flatten(prefix: list[str], value: object) -> Iterator[tuple[str, object]]:
    if isinstance(value, dict):
        for name, items in value.items():
            for item in items:
                if name == _UNKNOWN_KEY:
                    yield ".".join(prefix), NOT_LITERAL  # anything under prefix may be set
                else:
                    yield from _flatten([*prefix, name], item)
    else:
        yield ".".join(prefix), value


@dataclass(frozen=True)
class Statement:
    root: Optional[str]  # the path assigned; "" may set anything; None: only its leaves (return [...])
    leaves: tuple[tuple[str, object], ...]  # (path, value) under root; none for an empty array


def _stmt(root: Optional[str], value: object) -> Statement:
    return Statement(root, tuple(_flatten(root.split(".") if root else [], value)))


def _define(p: _Parser) -> list[Statement]:
    p.take(), p.take()
    name = p.literal()
    if p.peek()[1] != ",":
        return []
    p.take()
    value = p.literal()
    return [Statement(name, ((name, value),))] if isinstance(name, str) else [_stmt("", NOT_LITERAL)]


def _const(p: _Parser) -> list[Statement]:
    p.take()
    if p.peek()[0] == "name" and p.peek(1)[0] == "name" and p.peek(2)[1] == "=":
        p.take()
    if p.peek()[0] != "name" or p.peek(1)[1] != "=":
        return []
    name = p.take()[1]
    p.take()
    return [_stmt(name, p.literal())]


def _assignment(p: _Parser) -> list[Statement]:
    path = [p.take()[1][1:]]
    while p.peek()[1] == "[":
        p.take()
        name = _key_text(p.literal(("]",)))
        if p.peek()[1] != "]":
            return []
        p.take()
        if name is None:
            return [_stmt(".".join(path), NOT_LITERAL)]  # $x[$i] = ... or $x[] = ...
        path.append(name)
    root = ".".join(path)
    if p.peek()[0] == "compound":
        return [_stmt(root, NOT_LITERAL)]
    if p.peek()[1] != "=":
        return []
    p.take()
    if p.peek()[1] == "&":
        return [_stmt(root, NOT_LITERAL)]
    return [_stmt(root, p.literal())]


def statements(text: str) -> list[Statement]:
    p = _Parser(tokens(text))
    found: list[Statement] = []
    while p.peek()[0] != "eof":
        kind, word = p.peek()
        low = word.lower().lstrip("\\")
        if kind == "name" and low == "define" and p.peek(1)[1] == "(":
            found.extend(_define(p))
        elif kind == "name" and low == "const":
            found.extend(_const(p))
        elif kind == "var":
            found.extend(_assignment(p))
        elif kind == "name" and low == "return":
            p.take()
            value = p.literal()
            if isinstance(value, dict):
                found.append(_stmt(None, value))
        elif kind == "name" and low in ("extract", "parse_str", "putenv") and p.peek(1)[1] == "(":
            found.append(_stmt("", NOT_LITERAL))  # can set any variable
            p.take()
        else:
            p.take()
    return found


def _overlap(path: str, key: str) -> bool:
    return path == "" or path == key or key.startswith(path + ".") or path.startswith(key + ".")


def _touches(st: Statement, key: str) -> bool:
    return (st.root is not None and _overlap(st.root, key)) or any(_overlap(path, key) for path, _ in st.leaves)


def lookup(text: str, key: str) -> Union[list[str], object]:
    touching = [st for st in statements(text) if _touches(st, key)]
    found: list[str] = []
    for st in touching:
        for path, value in st.leaves:
            if path == key and isinstance(value, str):
                found.append(value)
            elif path == key or path.startswith(key + ".") or \
                    (value is NOT_LITERAL and (path == "" or key.startswith(path + "."))):
                return NOT_LITERAL
    if len(touching) > 1 and not all(st.root == key and len(st.leaves) == 1 for st in touching):
        return NOT_LITERAL  # e.g. $c = []; ... $c['k'] = 'v'; or $c['db'] = 'x' over an array: order matters
    return found
