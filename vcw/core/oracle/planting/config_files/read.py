import json
import re
from typing import TYPE_CHECKING, Callable, Iterable

import yaml

from vcw.utils import php
from vcw.core.oracle.planting.planter import Ctx, Observation, Planter, PlantError, run_in
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import AppOwned

_ENV_LINE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*?)\s*")
_INI_SECTION = re.compile(r"\s*\[([^\]]+)\]\s*(?:[;#].*)?")
_INI_LINE = re.compile(r"\s*([^=\s\[][^=]*?)\s*=\s*(.*?)\s*")
_INLINE_COMMENT = re.compile(r"\s[#;]")
_INI_SPECIAL = set(';{}|&~![()^"')


class Ambiguous(Exception):
    pass


def _unquote(raw: str, ini: bool = False) -> str:
    if raw.startswith(("'", '"')):
        q, inner = raw[0], raw[1:-1]
        if len(raw) < 2 or raw[-1] != q or q in inner:
            raise Ambiguous("a quote inside the value, or an unbalanced one (a multi-line value?)")
        if "\\" in inner:
            raise Ambiguous("a backslash in a quoted value: loaders unescape differently")
        if q == '"' and "$" in inner:
            raise Ambiguous("a double-quoted value with $ may be expanded")
        return inner
    if "'" in raw or '"' in raw:
        raise Ambiguous("a quote inside an unquoted value")
    if _INLINE_COMMENT.search(raw):
        raise Ambiguous("an unquoted value with an inline comment marker")
    if "$" in raw:
        raise Ambiguous("an unquoted value with $ may be expanded")
    if ini and _INI_SPECIAL & set(raw):
        raise Ambiguous("an unquoted ini value with a character PHP's parser treats specially")
    return raw


def _comment_or_blank(line: str, markers: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped[0] in markers


def _single(found: list[str]) -> Observation:
    if not found:
        return Observation("absent")
    if len(set(found)) > 1:
        return Observation("unknown", "the key is defined more than once with different values")
    return Observation("value", found[0])


def env_entries(lines: Iterable[str]) -> list[tuple[str, str]]:
    entries = []
    for i, line in enumerate(lines):
        if _comment_or_blank(line, "#"):
            continue
        m = _ENV_LINE.fullmatch(line)
        if not m:
            raise Ambiguous(f"line {i + 1} is not NAME=value")
        entries.append((m.group(1), _quoting_checked(m.group(2))))
    return entries


def _env(text: str, key: str) -> Observation:
    return _single([_unquote(raw) for name, raw in env_entries(text.splitlines()) if name == key])


def _quoting_checked(raw: str) -> str:
    if raw.startswith(("'", '"')) and (len(raw) < 2 or raw[-1] != raw[0] or raw[0] in raw[1:-1]):
        raise Ambiguous("an unbalanced quote (a multi-line value?)")
    if not raw.startswith(("'", '"')) and ("'" in raw or '"' in raw):
        raise Ambiguous("a stray quote (the end of a multi-line value?)")
    return raw


def ini_entries(lines: Iterable[str]) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    section = ""
    for i, line in enumerate(lines):
        if _comment_or_blank(line, "#;"):
            continue
        head = _INI_SECTION.fullmatch(line)
        if head:
            section = head.group(1).strip()
            continue
        m = _INI_LINE.fullmatch(line)
        if not m:
            raise Ambiguous(f"line {i + 1} is not a section, a comment or name = value")
        entries.append((section, m.group(1), _quoting_checked(m.group(2))))
    return entries


def _ini(text: str, key: str) -> Observation:
    entries = ini_entries(text.splitlines())
    readings = {(s, n) for s, n, _ in entries if (f"{s}.{n}" if s else n) == key}
    if len(readings) > 1:
        return Observation("unknown", "the key can be read as more than one section and name")
    return _single([_unquote(v, ini=True) for s, n, v in entries if (s, n) in readings])


def _walk(doc: object, key: str) -> Observation:
    node = doc
    for part in key.split("."):
        if isinstance(node, dict):
            if part not in node:
                return Observation("absent")
            node = node[part]
        elif isinstance(node, list) and part.isdigit():
            if int(part) >= len(node):
                return Observation("absent")
            node = node[int(part)]
        else:
            return Observation("unknown", "the path goes through something that is not an object")
    if not isinstance(node, str):
        return Observation("unknown", "the key does not hold a string")
    return Observation("value", node)


def _no_duplicates(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Ambiguous("duplicate key in an object")
    return dict(pairs)


def _json(text: str, key: str) -> Observation:
    return _walk(json.loads(text, object_pairs_hook=_no_duplicates), key)


class _StrictLoader(yaml.BaseLoader):

    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(k, deep=deep) for k, _ in node.value]
        if any(not isinstance(k, str) for k in keys) or len(keys) != len(set(keys)):
            raise Ambiguous("a duplicate or non-string key in a mapping")
        return super().construct_mapping(node, deep=deep)


def _yaml(text: str, key: str) -> Observation:
    docs = list(yaml.load_all(text, Loader=_StrictLoader))
    if len(docs) != 1:
        return Observation("unknown", f"expected one YAML document, found {len(docs)}")
    return _walk(docs[0], key)


def _php(text: str, key: str) -> Observation:
    found = php.lookup(text, key)
    if not isinstance(found, list):  # php.NOT_LITERAL, the only other thing lookup returns
        return Observation("unknown", "the key is not set to a literal string")
    return _single(found)


PARSERS: dict[str, Callable[[str, str], Observation]] = {
    "env": _env, "ini": _ini, "json": _json, "yaml": _yaml, "php": _php}


# fail closed: whenever loaders could read the file differently, the answer is unknown, never a guess
def lookup(fmt: str, text: str, key: str) -> Observation:
    if fmt not in PARSERS:
        return Observation("unknown", f"unsupported format {fmt!r}")
    try:
        obs = PARSERS[fmt](text, key)
    except (Ambiguous, php.PHPSyntax) as e:
        return Observation("unknown", str(e))
    except (ValueError, yaml.YAMLError, RecursionError) as e:
        return Observation("unknown", f"cannot parse the {fmt} file: {type(e).__name__}")
    if obs.state == "value" and not obs.text:
        return Observation("unknown", "the key holds an empty string")
    return obs


READ_LIMIT = 1 << 20


class ExtractPlanter(Planter):
    def __init__(self, loc: "AppOwned"):
        self.loc = loc

    def plant(self, ctx: Ctx, value: str) -> None:
        raise PlantError(Code.PLANT_FAILED, "extract locations are read, never planted")

    def check(self, ctx: Ctx) -> Observation:
        r = run_in(ctx, self.loc.service, ["cat", "--", self.loc.file])
        if r.rc != 0:
            return Observation("unknown", f"cannot read {self.loc.file}: {r.err.strip()[-200:]}")
        if len(r.out) > READ_LIMIT:
            return Observation("unknown", f"{self.loc.file} is larger than {READ_LIMIT} characters")
        obs = lookup(self.loc.format, r.out, self.loc.key)
        if obs.state == "value" and "\ufffd" in obs.text:
            return Observation("unknown", "the value is not valid UTF-8")
        return obs
