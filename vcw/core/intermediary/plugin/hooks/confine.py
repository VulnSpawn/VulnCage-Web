import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

NO_VIEW = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".tif", ".tiff", ".heic", ".avif", ".pdf")
# the words of every reason: written here by assemble_plugin(), since nothing in this script imports vcw
REASONS = json.loads(Path(__file__).with_name("denials.json").read_text(encoding="utf-8"))
# the directory names come from vcw/model/records/output_dir.py: MAP_DIR, BRIEFS_DIR
TREES = {"mapper": ("map", "map/src"), "adapter": ("briefs",)}
SEARCHES = ("Glob", "Grep")
_WILDCARD = re.compile(r"[*?\[{]")
_LEAVES = re.compile(r"\.\.|[{,]/")  # a pattern that climbs, or whose alternative is absolute


def deny(slug: str, **fill: str) -> None:
    reason = REASONS[slug]
    for name, value in fill.items():
        reason = reason.replace("{" + name + "}", value)
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                             "permissionDecisionReason": reason}}))
    sys.exit(0)


def place(tool: str, args: dict) -> Optional[str]:
    """Where the call reads, as the tool spells it. A Glob reads below its pattern's fixed start; None for a
    pattern that could leave that start."""
    if tool not in SEARCHES:
        return args["file_path"]
    root = args.get("path") or "."
    if tool == "Grep":
        return root
    if _LEAVES.search(args["pattern"]):
        return None
    return os.path.join(root, _WILDCARD.split(args["pattern"])[0])


def main() -> None:
    event = json.load(sys.stdin)
    run = os.environ.get("VCW_RUN_DIR")
    role = str(event.get("agent_type") or "").rpartition(":")[2]
    if not run:
        return  # the plugin loaded outside `vcw evaluate`
    if role not in TREES:
        deny("not-an-agent")
    args = event.get("tool_input") or {}
    if os.environ.get("VCW_NO_IMAGES") and str(args.get("file_path", "")).lower().endswith(NO_VIEW):
        deny("no-image")
    trees = [(Path(run) / t).resolve() for t in TREES[role]]
    read = place(event["tool_name"], args)
    if read is None or not any((Path(event["cwd"]) / read).resolve().is_relative_to(t) for t in trees):
        deny("outside-the-tree", where=str(Path(run) / TREES[role][0]))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # a check that cannot be made refuses the read: a hook that crashes does not block
        deny("not-checked", error=f"{type(e).__name__}: {e}")
