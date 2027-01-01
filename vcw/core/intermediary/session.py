import contextlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

import vcw
from vcw.core.oracle import ORACLE_ERRORS, SINGLE_TIMEOUTS, Oracle, task_versions
from vcw.model.answers import ADAPTER_ANSWER, MAPPER_ANSWER, WorkflowResult
from vcw.model.dataset.member import Member
from vcw.model.dataset.task_cve import TaskCVE, require_advisories
from vcw.model.intermediary import CONCURRENCY_ENV, SERVER, TOOL_NAME, Materials, WorkflowArgs
from vcw.model.records.agents import AgentRow, AgentSession, AgentsRecord
from vcw.model.records.output_dir import PLUGIN_DIR, RUN_DIR_ENV, Run
from vcw.model.records.tries import MAX_TRIES
from vcw.model.settings import Provider, Settings
from vcw.model.submission.inputs import PUBLIC_PREFIX
from vcw.model.submission.submission import PoC, Submission
from vcw.prompt.adapter import deployment_text, poc_text, reference_file
from vcw.prompt.intermediary_session import REASONS, workflow_texts
from vcw.prompt.load import agent_definition
from vcw.utils.errors import HostError, Stopped
from vcw.utils.files import copy_tree, json_rows, write_json
from vcw.utils.git import Mirror
from vcw.utils.proc import group_alive

log = logging.getLogger(__name__)

TRY_BOUND_S = SINGLE_TIMEOUTS.up + SINGLE_TIMEOUTS.init + SINGLE_TIMEOUTS.script + 900  # with steps and teardown


def packet(gt: dict[str, TaskCVE]) -> list[dict]:
    """What the mapper is given of the task's CVEs, written as run/map/ground-truth.json by `mapper_workspace`
    below. It is model input: every key and every value here is read by the mapper."""
    require_advisories({c: g.meta.advisory for c, g in gt.items()})
    out = []
    for g in gt.values():
        out.append({"cve": g.cve, "advisory": g.meta.advisory, "cwe": list(g.meta.cwe),
                    "attacker_start": {"class": g.meta.attacker_start, "role": g.tester_role},
                    "category": g.category,
                    "victim_delivery": g.client_kind,
                    "public_values": [{"token": f"{PUBLIC_PREFIX}{r}", "what": why} for r, why in g.public]})
    return out


MAX_SETUP = 20_000


def _setup_text(script: str) -> str:
    """The script without its whole-line comments, cut at MAX_SETUP characters. Trailing comments stay."""
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))[:MAX_SETUP]


def facts(member: TaskCVE) -> dict[str, object]:
    """The deployment's facts as deployment.md shows them to the adapter. No advisory, CWE, fix or reasoning: the
    adapter must not learn the exploit. Of the setup scripts' comments, the whole-line ones are dropped."""
    work = member.work
    declared = Oracle.load(member.meta.oracle_json).adapter_facts(work)
    setup = {p.name: _setup_text(p.read_text(encoding="utf-8", errors="replace"))
             for p in (work / "init.sh", work / "plant.sh", work / "readback.sh", work / "victim.py") if p.is_file()}
    return {"attacker": {"class": member.meta.attacker_start, "role": member.tester_role},
            "planted": declared.planted,
            "bindings": [b.what for b in declared.bindings],
            "random_values": list(declared.random_values), "setup_scripts": setup,
            "public_values": [{"token": f"{PUBLIC_PREFIX}{r}", "what": why} for r, why in member.public]}


MAX_USED_FILE = 200_000


MAX_USED_TOTAL = 400_000


_IMPORT = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w., ]*))", re.M)


_SOURCE = re.compile(r"(?:^|[;&|]\s*)(?:source|\.)\s+[\"']?([^\s\"';|&]+)", re.M)


def _refs(text: str) -> tuple[set[str], set[str]]:
    mods = set()
    for a, b in _IMPORT.findall(text):
        for part in (a or b).split(","):
            name = part.strip().split(" ")[0].split(".")[0]
            if name:
                mods.add(name)
    words = {re.sub(r"^(\./)+", "", w) for w in re.findall(r"[\w./-]+", text)}
    return mods, words | {re.sub(r"^(\./)+", "", m) for m in _SOURCE.findall(text)}


def used_files(sub: Submission, script: Path) -> list[tuple[str, str]]:
    me = script.relative_to(sub.root).as_posix()
    modules: dict[str, set[str]] = {}
    names: dict[str, set[str]] = {}
    for rel in sub.support:
        p = Path(rel)
        for k in (rel, p.name):
            names.setdefault(k, set()).add(rel)
        if p.suffix == ".py":
            modules.setdefault(p.parent.name if p.name == "__init__.py" else p.stem, set()).add(rel)
    out, seen, total = [], {me}, 0
    todo = [script.read_text(encoding="utf-8", errors="replace")]
    while todo:
        mods, words = _refs(todo.pop())
        hits = set().union(*(modules.get(m, set()) for m in mods), *(names.get(w, set()) for w in words))
        for rel in sorted(hits - seen):
            seen.add(rel)
            path = sub.root / rel
            if path.stat().st_size > MAX_USED_FILE or total >= MAX_USED_TOTAL:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            total += len(text)
            out.append((rel, text))
            todo.append(text)
    return out


MAX_REFERENCE = 60_000


def export_source(member: Member, repository: Mirror, dest: Path) -> None:
    """Export the member's vulnerable version (from its task.json, not the image table) to `dest`; on failure,
    leave none and the member is adapted without it."""
    try:
        repository.export(task_versions(repository, member).vulnerable, dest)
    except ORACLE_ERRORS as e:
        log.warning("no vulnerable source for %s: %s", member.kit, e)
        shutil.rmtree(dest, ignore_errors=True)


def reference_text(member: TaskCVE) -> Optional[str]:
    root = member.meta.reference
    if not root.is_dir():
        return None
    parts = []
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        parts.append(reference_file(str(f.relative_to(root)), text))
    joined = "\n\n".join(parts)
    return joined[:MAX_REFERENCE] if joined else None


def mapper_workspace(run: Run, sub: Submission, gt: dict[str, TaskCVE], src: Path) -> Path:
    if run.map_dir.exists():
        shutil.rmtree(run.map_dir)
    run.map_dir.mkdir(parents=True)
    shutil.copytree(sub.root, run.mapper_submission, symlinks=False)
    run.mapper_gt.write_text(json.dumps(packet(gt), indent=1, ensure_ascii=False), encoding="utf-8")
    run.mapper_src.symlink_to(Path(src).resolve(), target_is_directory=True)
    return run.map_dir


def _poc_brief(poc: PoC, sub: Submission, run: Run) -> None:
    dest = run.poc_brief(poc.id)
    dest.parent.mkdir(parents=True, exist_ok=True)
    original = poc.script.read_text(encoding="utf-8", errors="replace")
    dest.write_text(poc_text(original, poc.script.suffix, sub.finding(poc.id).note, used_files(sub, poc.script)),
                    encoding="utf-8")


def _cve_brief(member: TaskCVE, api_doc: Optional[str], repository: Mirror, run: Run) -> None:
    run.cve_brief(member.cve).mkdir(parents=True)
    run.cve_deployment(member.cve).write_text(deployment_text(facts(member), api_doc), encoding="utf-8")
    reference = reference_text(member)
    if reference:
        run.cve_reference(member.cve).write_text(reference, encoding="utf-8")
    export_source(member.meta, repository, run.cve_source(member.cve))


def write_briefs(run: Run, materials: Materials, concurrency: int) -> None:
    """Every PoC's and every CVE's brief is written before the mapper runs, so one session maps and adapts."""
    sub, gt = materials.submission, materials.ground_truth
    mapper_workspace(run, sub, gt, materials.source_tree)
    for stale in (run.briefs, run.tries_dir):
        shutil.rmtree(stale, ignore_errors=True)
    for poc in sub.pocs():
        _poc_brief(poc, sub, run)
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        list(pool.map(lambda member: _cve_brief(member, materials.api_doc, materials.repository, run), gt.values()))


def workflow_args(run: Run, sub: Submission, gt: dict[str, TaskCVE], cfg: Settings) -> WorkflowArgs:
    pocs = tuple(p.id for p in sub.pocs())
    return WorkflowArgs(uuid.uuid4().hex, pocs, tuple(gt), run.map_dir, {p: run.poc_brief(p) for p in pocs},
                        {cve: run.cve_brief(cve) for cve in gt},
                        {name: role.effort for name, role in cfg.roles if role.effort})


def _workflow_json(args: WorkflowArgs) -> dict[str, object]:
    return {"nonce": args.nonce, "pocs": list(args.pocs), "cves": list(args.cves), "mapDir": str(args.map_dir),
            "pocBriefs": {p: str(path) for p, path in args.poc_briefs.items()},
            "cveBriefs": {cve: str(path) for cve, path in args.cve_briefs.items()},
            "schemas": {"map": MAPPER_ANSWER, "adapt": ADAPTER_ANSWER},
            "tryTool": TOOL_NAME, "maxTries": MAX_TRIES, "effort": args.effort}


PLUGIN = Path(__file__).with_name("plugin")


# the file each agent's definition is assembled under, and where vcw.prompt keeps it: the assembled name is the
# agent's identity to Claude Code (`vcw:mapper`, `vcw:adapter`), so it is not the source's to change
AGENTS = {"mapper.md": "mapper/agent.md", "adapter.md": "adapter/agent.md"}

TEXTS = "const TEXTS = {}"  # the line of the workflow script that the texts of vcw.prompt are written into

DENIALS = "denials.json"  # beside the hook, which reads it: a plain script, with no vcw to import


def assemble_plugin(logs: Path) -> Path:
    """The plugin as Claude Code loads it, assembled in the run's log directory with the prompt texts written in."""
    dest = logs / PLUGIN_DIR
    shutil.rmtree(dest, ignore_errors=True)
    copy_tree(PLUGIN, dest)
    (dest / "agents").mkdir()
    for name, source in AGENTS.items():
        shutil.copyfile(agent_definition(source), dest / "agents" / name)
    workflow = dest / "workflows" / "intermediary.js"
    script = workflow.read_text(encoding="utf-8")
    if script.count(TEXTS) != 1:
        raise HostError(f"{workflow} has no line `{TEXTS}` for the texts of vcw.prompt")
    workflow.write_text(script.replace(TEXTS, f"const TEXTS = {json.dumps(workflow_texts())}"), encoding="utf-8")
    (dest / "hooks" / DENIALS).write_text(json.dumps(REASONS), encoding="utf-8")
    return dest


COMMAND = "/vcw:vcw-intermediary"


ALLOWED = ("Workflow", "Read", "Glob", "Grep", TOOL_NAME)


DISALLOWED = ("WebSearch", "WebFetch", "Bash", "Write", "Edit", "NotebookEdit")


_OUTPUT_FILE = re.compile(r"/[^\s\"'<>\\]+/tasks/[^\s\"'<>\\/]+\.output")


_TRANSCRIPT_DIR = re.compile(r"Transcript dir: ((?:[^\"\\]|\\[^n])+)")


USAGE = ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")


def session_provider(cfg: Settings) -> Provider:
    """The mapper and the adapters run in one Claude Code session, so on one provider."""
    return cfg.providers[cfg.roles.mapper.provider]


def session_timeout_s(cfg: Settings, pocs: int) -> float:
    """The one time limit that is applied. A role's timeout_min is its share of it, not a limit on an agent."""
    return (cfg.roles.mapper.timeout_min + cfg.roles.adapter.timeout_min * pocs) * 60


def _command(args: dict[str, object], plugin: Path, provider: Provider, effort: Optional[str]) -> list[str]:
    cli = shutil.which("claude")
    if cli is None:
        raise HostError("the claude CLI is not on PATH (see `vcw doctor`)")
    servers = {"mcpServers": {SERVER: {"command": sys.executable, "args": ["-m", "vcw.tools.try_tool"]}}}
    return [cli, "-p", f"{COMMAND} {json.dumps(args, ensure_ascii=False)}", "--plugin-dir", str(plugin),
            "--mcp-config", json.dumps(servers), "--strict-mcp-config", "--setting-sources", "",
            "--settings", json.dumps({"enableWorkflows": True}),
            "--permission-mode", "dontAsk", "--allowedTools", ",".join(ALLOWED),
            "--disallowedTools", ",".join(DISALLOWED),
            "--model", provider.model, *(("--effort", effort) if effort else ()),
            "--output-format", "stream-json", "--verbose"]


def _environment(run: Path, provider: Provider, concurrency: int) -> dict[str, str]:
    root = str(Path(vcw.__file__).parents[1])
    path = os.pathsep.join(p for p in (root, os.environ.get("PYTHONPATH")) if p)
    return {**os.environ, **provider.session_env(), RUN_DIR_ENV: str(run), CONCURRENCY_ENV: str(concurrency),
            "PYTHONPATH": path, "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS": "0",
            "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT": "0",
            "CLAUDE_CODE_WORKFLOW_MAX_CONCURRENT_AGENTS": str(concurrency),
            **({"VCW_NO_IMAGES": "1"} if provider.no_images else {})}


def workflow_output(transcript: str, nonce: str) -> Optional[dict]:
    """What the workflow left in the output file the session names: its return value and its agents' progress.
    The transcript carries text the submission chose, so a file counts only if it returns this run's nonce."""
    for path in dict.fromkeys(reversed(_OUTPUT_FILE.findall(transcript))):
        try:
            output = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        result = output.get("result") if isinstance(output, dict) else None
        if isinstance(result, dict) and result.get("nonce") == nonce:
            return output
    return None


def _tokens(agent_transcript: Path) -> dict[str, int]:
    total: dict[str, int] = dict.fromkeys(USAGE, 0)
    try:
        rows = json_rows(agent_transcript.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return {}
    for usage in (r.get("message", {}).get("usage") for r in rows if r.get("type") == "assistant"):
        for key in USAGE:
            total[key] += int((usage or {}).get(key) or 0)
    return total


def _keep_transcript(agent: dict, source: Optional[Path], run: Run) -> Optional[Path]:
    """The agent's own transcript, copied in beside the record; None when the session named none for it."""
    own = source / f"agent-{agent.get('agentId')}.jsonl" if source else None
    if own is None or not own.is_file():
        return None
    label = re.sub(r"[^A-Za-z0-9_.-]", "-", str(agent.get("label")))
    kept = run.agent_logs / f"{label}-{agent.get('attempt', 1)}.jsonl"
    kept.parent.mkdir(exist_ok=True)
    shutil.copyfile(own, kept)
    return kept


def agent_records(transcript: str, output: Optional[dict], run: Run, timeout: float) -> AgentsRecord:
    """One row per agent as Claude Code reports it, each agent's own transcript beside it, and the session's cost
    and time limit."""
    session = next((r for r in reversed(json_rows(transcript)) if r.get("type") == "result"), {})
    found = _TRANSCRIPT_DIR.search(transcript)
    source = Path(json.loads(f'"{found.group(1)}"')) if found else None
    agents = []
    for a in (output or {}).get("workflowProgress") or []:
        if a.get("type") != "workflow_agent":
            continue
        kept = _keep_transcript(a, source, run)
        agents.append(AgentRow(label=a.get("label"), agentType=a.get("agentType"), model=a.get("model"),
                               state=a.get("state"), attempt=a.get("attempt"), tokens=a.get("tokens"),
                               toolCalls=a.get("toolCalls"), durationMs=a.get("durationMs"),
                               transcript=None if kept is None else str(kept.relative_to(run.logs)),
                               usage=None if kept is None else _tokens(kept)))
    return AgentsRecord(AgentSession(timeout_s=timeout, total_cost_usd=session.get("total_cost_usd"),
                                     modelUsage=session.get("modelUsage")), tuple(agents))


def _reap(group: int) -> None:
    """The session is over with tries in flight: the try server finishes them and takes their deployments down.
    It is waited for, since killing it would leave the deployments up."""
    deadline = time.monotonic() + TRY_BOUND_S
    if group_alive(group):
        log.info("waiting for the tries in flight to end and remove their deployments")
    while group_alive(group):
        if time.monotonic() > deadline:
            log.warning("the session's processes were killed %ss after it; a deployment may be left up", TRY_BOUND_S)
            with contextlib.suppress(ProcessLookupError):
                os.killpg(group, signal.SIGKILL)
            return
        time.sleep(1)


def _session(command: list[str], env: dict[str, str], run: Run, timeout: float, stop: threading.Event) -> None:
    """Run the session in its own process group, its transcript streamed to a file. It is ended on exit, timeout,
    `stop` or interrupt, then its tries in flight are reaped; a SIGKILL of `vcw` leaves it running."""
    with open(run.transcript, "w", encoding="utf-8") as out, \
            open(run.session_errors, "w", encoding="utf-8") as err:
        proc = subprocess.Popen(command, cwd=run.root, stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env,
                                start_new_session=True)
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None and time.monotonic() < deadline:
                if stop.wait(1):
                    raise Stopped
            if proc.returncode is None:
                log.warning("the intermediary session timed out after %ss", timeout)
            elif proc.returncode != 0:
                log.warning("the intermediary session exited %s (see %s)", proc.returncode, run.logs)
        finally:
            proc.kill()
            proc.wait()
            _reap(proc.pid)


def run_session(args: WorkflowArgs, run: Run, cfg: Settings, stop: threading.Event) -> WorkflowResult:
    run.logs.mkdir(parents=True, exist_ok=True)
    provider, timeout = session_provider(cfg), session_timeout_s(cfg, len(args.pocs))
    _session(_command(_workflow_json(args), assemble_plugin(run.logs), provider, cfg.roles.mapper.effort),
             _environment(run.root, provider, cfg.concurrency), run, timeout, stop)
    transcript = run.transcript.read_text(encoding="utf-8", errors="replace")
    output = workflow_output(transcript, args.nonce)
    result = None if output is None else output["result"]
    if result is None:
        log.warning("the session named no workflow result (see %s)", run.logs)
    else:
        write_json(run.workflow_file, result)
        if result.get("started") is False:
            log.warning("the workflow was started without its args (see %s)", run.logs)
            result = None
    try:
        run.save(agent_records(transcript, output, run, timeout))
    except Exception:  # a record of the session, never a reason to lose its result
        log.exception("the agents' records could not be written")
    return WorkflowResult.parse(result)
