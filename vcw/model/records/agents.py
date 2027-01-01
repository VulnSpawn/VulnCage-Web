from typing import ClassVar, Optional

from pydantic.dataclasses import dataclass as declared

from vcw.model.records.record import Record


@declared(frozen=True)
class AgentRow(Record):
    """One agent of the session in Claude Code's own field names and shapes; a field in another shape is refused.
    `transcript` names the agent's transcript and is set exactly when `usage`, read from it, is."""
    label: Optional[str] = None
    agentType: Optional[str] = None
    model: Optional[str] = None
    state: Optional[str] = None
    attempt: Optional[int] = None
    tokens: Optional[int] = None
    toolCalls: Optional[int] = None
    durationMs: Optional[int] = None
    transcript: Optional[str] = None
    usage: Optional[dict[str, int]] = None  # the token counters read off the transcript, summed over its turns

    absent_when_none: ClassVar[tuple[str, ...]] = ("transcript", "usage")


@declared(frozen=True)
class AgentSession(Record):
    """What agents.json says of the session as a whole, under Claude Code's names again. Claude Code gives a cost
    for the session only, so no row has one, and the time limit is the one the session was given."""
    timeout_s: float = 0.0
    # A cost of nothing reaches us as `0` as readily as `0.0`, and reading it as a float would write back the `0.0`
    # the file does not have; `modelUsage` is a block of per-model counters whose shape is the tool's, is shown to
    # a reader and is never read again.
    total_cost_usd: object = None
    modelUsage: object = None


@declared(frozen=True)
class AgentsRecord(Record):
    """intermediary/agents.json: the session, and one row per agent of it."""
    session: AgentSession = AgentSession()
    agents: tuple[AgentRow, ...] = ()

    run_file: ClassVar[str] = "agents_file"
