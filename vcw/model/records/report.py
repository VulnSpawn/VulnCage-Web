from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Row:
    """One evaluation in the table. The fields are report.json's own, in its order."""
    task_id: str
    release: str
    track: str
    total: int
    score: int
    # machine failures (score.json; eval.json for the mapper's and the adapter's): the score is a lower bound
    complete: bool
    agent: Optional[str]


@dataclass(frozen=True)
class TrackTotal:
    """One track's tasks added up. Tracks are never added together, so each is its own total."""
    tasks: int
    solved: int
    members: int
    rate: float
    releases: tuple[str, ...]
