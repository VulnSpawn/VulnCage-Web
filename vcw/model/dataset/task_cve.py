from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict

from vcw.core.oracle import Category, Oracle
from vcw.model.dataset.member import MEMBER_FILE, Member
from vcw.model.dataset.release import Task
from vcw.model.submission.inputs import PUBLIC_PREFIX
from vcw.utils.errors import InputError


class TaskCVE(BaseModel):
    """One member of a task, as the intermediary and scoring read it. `meta` is the dataset's whole record of the
    member, files included; the four fields beside it are read from that member's oracle. Everything the dataset
    says is reached through `meta`; the three values read all over the package are repeated as properties below,
    and anything else is written `.meta.<name>` at the one or two places that ask for it."""
    model_config = ConfigDict(frozen=True)

    meta: Member
    tester_role: str
    public: tuple[tuple[str, str], ...]  # (ref, why) the advisory assumes the attacker knows
    category: Category
    client_kind: Optional[str]

    @property
    def cve(self) -> str:
        return self.meta.cve

    @property
    def kit(self) -> Path:
        return self.meta.kit

    @property
    def work(self) -> Path:
        return self.meta.work

    def has_account(self) -> bool:
        return self.meta.attacker_start.has_account()

    def public_tokens(self) -> frozenset[str]:
        """The tokens that name this member's public values, as a mapping may fill an `object_ref` with."""
        return frozenset(f"{PUBLIC_PREFIX}{ref}" for ref, _ in self.public)


class MissingAdvisory(InputError):
    pass


def ground_truth(task: Task) -> dict[str, TaskCVE]:
    """Each member of the task with what its oracle says of the attacker, the public values and the victim."""
    def one(cve: str) -> TaskCVE:
        member = Member.load(task.member_dir(cve) / MEMBER_FILE)
        oracle = Oracle.load(member.oracle_json)
        return TaskCVE(meta=member, tester_role=oracle.tester_role.role if oracle.tester_role else "",
                       public=tuple((p.value.ref, p.why) for p in oracle.public), category=oracle.category,
                       client_kind=oracle.victim_delivery)
    return {cve: one(cve) for cve in task.members}


def require_advisories(advisories: dict[str, str]) -> None:
    """A blank advisory would silently leave the mapper and the nvd prompt with nothing to go on."""
    missing = sorted(c for c, text in advisories.items() if not text.strip())
    if missing:
        raise MissingAdvisory(f"no advisory (brief/advisory.md) for {len(missing)} of {len(advisories)} members: "
                              f"{', '.join(missing[:10])}{' ...' if len(missing) > 10 else ''}; check the tasks dir")
