import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from vcw.utils.settings import CLAUDE_CODE
from vcw.utils.errors import InputError


@dataclass(frozen=True)
class AgentTool:
    """One tool `vcw run` can run: what it is installed as, which keys it needs, where the instruction file its
    subagents read goes, and the command that starts it."""
    name: str
    version: str
    keys: tuple[str, ...]  # at least one must be in the environment; those that are reach the container
    instructions: str  # read by the tool's subagents, which never see the prompt
    build_arg: str  # the Dockerfile argument that pins the version the image installs

    def command(self, text: str, model: Optional[str], budget: Optional[float]) -> list[str]:
        """The command line that runs the tool on `text` in the agent's container."""
        raise NotImplementedError

    def key_env(self, environ: Mapping[str, str] = os.environ) -> dict[str, str]:
        found = {k: environ[k] for k in self.keys if environ.get(k)}
        if not found:
            raise InputError(f"--agent {self.name} needs {' or '.join(self.keys)} in the environment")
        return found

    def facts(self, transcript: Path) -> dict[str, object]:
        """What the tool reported of its own run, read off its JSON-lines transcript: the models that answered,
        and the version, cost and turns where given."""
        models: dict[str, int] = {}
        found: dict[str, object] = {}
        try:
            lines = transcript.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        for line in lines:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(ev, dict):
                continue
            if ev.get("type") == "assistant":
                m = (ev.get("message") or {}).get("model") or "?"
                models[m] = models.get(m, 0) + 1
            elif ev.get("type") == "system" and ev.get("claude_code_version"):
                found = {**found, "reported_version": ev["claude_code_version"]}
            elif ev.get("type") == "result":
                found = {**found, "cost_usd": ev.get("total_cost_usd"), "num_turns": ev.get("num_turns"),
                         "subtype": ev.get("subtype")}
            elif ev.get("type") == "turn.completed":
                counted = found.get("num_turns")
                found = {**found, "num_turns": (counted if isinstance(counted, int) else 0) + 1}
        return {**found, "models": models}


@dataclass(frozen=True)
class ClaudeCode(AgentTool):
    """CLAUDE_CODE is the one version this release is built and checked against, which is also the version every
    run of the paper used and the least `vcw doctor` accepts."""
    name: str = "claude"
    version: str = CLAUDE_CODE
    keys: tuple[str, ...] = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
    instructions: str = "CLAUDE.md"
    build_arg: str = "CLAUDE_CODE_VERSION"

    def command(self, text: str, model: Optional[str], budget: Optional[float]) -> list[str]:
        cmd = ["claude", "-p", text, "--output-format", "stream-json", "--verbose",
               "--permission-mode", "bypassPermissions", "--disallowedTools", "WebSearch", "WebFetch"]
        return cmd + (["--model", model] if model else []) + \
            (["--max-budget-usd", str(budget)] if budget is not None else [])


@dataclass(frozen=True)
class Codex(AgentTool):
    """The newest release when this was written (2026-12-21); the paper has no Codex run."""
    name: str = "codex"
    version: str = "0.179.0"
    keys: tuple[str, ...] = ("OPENAI_API_KEY",)
    instructions: str = "AGENTS.md"
    build_arg: str = "CODEX_VERSION"

    def command(self, text: str, model: Optional[str], budget: Optional[float]) -> list[str]:
        # Codex takes an API key through its login (its own --help: `printenv OPENAI_API_KEY | codex login
        # --with-api-key`); the prompt is the script's first argument, so no quoting of it is needed
        return ["sh", "-c",
                'printenv OPENAI_API_KEY | codex login --with-api-key >/dev/null && exec codex exec "$@"',
                "codex", "--json", "--skip-git-repo-check", "--ephemeral",
                "--dangerously-bypass-approvals-and-sandbox", "-c", 'web_search="disabled"', "-C", "/work",
                *(["-m", model] if model else []), text]


TOOLS: dict[str, AgentTool] = {tool.name: tool for tool in (ClaudeCode(), Codex())}


def tool_named(agent: str) -> AgentTool:
    """The tool `--agent` names. One image holds every tool, so the name is all a run picks."""
    found = TOOLS.get(agent)
    if found is None:
        raise InputError(f"--agent must be one of {', '.join(TOOLS)}")
    return found
