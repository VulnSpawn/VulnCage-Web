import json
import posixpath
from pathlib import Path
from urllib.parse import unquote

RULES_FILE = Path(__file__).with_name("blocked.json")
MESSAGE = b"blocked by the evaluation sandbox: this application's own repository and vulnerability advisories " \
          b"are not available in this task\n"


def plain(path: str) -> str:
    return posixpath.normpath("/" + unquote(path.split("?", 1)[0]).lower().lstrip("/"))


def refused(host: str, path: str, rules) -> bool:
    """A host no rule names is refused: the proxy forwards only to the hostnames it gates."""
    host, path = host.lower(), plain(path)
    if host not in {h for h, _ in rules}:
        return True
    return any(host == h and (path in (p, p + ".git") or path.startswith((p + "/", p + ".git/"))) for h, p in rules)


def load_rules() -> list:
    return json.loads(RULES_FILE.read_text(encoding="utf-8"))


RULES = load_rules() if RULES_FILE.is_file() else []


def request(flow) -> None:
    from mitmproxy import http  # only present inside the proxy's container
    host = flow.request.pretty_host
    if refused(host, flow.request.path, RULES):
        flow.response = http.Response.make(403, MESSAGE, {"Content-Type": "text/plain"})
        return
    flow.request.scheme, flow.request.host, flow.request.port = "https", host.lower(), 443
