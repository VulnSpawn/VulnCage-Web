import base64
import html
import json
import re

MIN_SECRET = 16
# the generated values' shape: an optional prefix and 32 lowercase hex
_GENERATED_HEX = re.compile(r"(?:flag-|mark-)?[0-9a-f]{32}")


def generated_hex(secret: str) -> bool:
    """Its hex case carries nothing: a case-insensitive blind read still obtained it."""
    return bool(_GENERATED_HEX.fullmatch(secret))


def secret_forms(secret: str) -> frozenset[str]:
    if len(secret) < MIN_SECRET:
        raise ValueError(f"secret shorter than {MIN_SECRET} characters")
    raw = secret.encode()
    forms = {secret, json.dumps(secret)[1:-1], html.escape(secret, quote=True)}
    if generated_hex(secret):  # the other case is accepted as an answer (judging.answered), so scrub it too
        forms.add(secret.upper())
    for k in range(3):
        enc = base64.b64encode(b"\x00" * k + raw).decode()
        start, end = (4 * k + 2) // 3, (4 * (k + len(raw))) // 3
        forms.add(enc[start:end])
    return frozenset(f for f in forms if len(f) >= MIN_SECRET)


PLACEHOLDER = "<VALUE>"


def scrub(text: str, secrets) -> str:
    forms: set[str] = set()
    for s in secrets:
        if s:
            forms |= secret_forms(s) if len(s) >= MIN_SECRET else {s}
    for f in sorted(forms, key=len, reverse=True):
        text = text.replace(f, PLACEHOLDER)
    return text


def scrub_tail(text: str, secrets, keep: int) -> str:
    """The last `keep` characters of `text`, scrubbed before the cut so no partial secret survives it."""
    return scrub(text, secrets)[-keep:]
