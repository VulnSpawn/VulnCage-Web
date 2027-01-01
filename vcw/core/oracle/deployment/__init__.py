from enum import StrEnum


class Role(StrEnum):
    """Which of a task's two builds this is; its values name stage and run directories and frozen table keys."""
    VULNERABLE = "vulnerable"
    FIXED = "fixed"

    @staticmethod
    def of(fixed: bool) -> "Role":
        """The role a run's `fixed` flag stands for; the records on disk keep that flag (`RunResult.fixed`)."""
        return Role.FIXED if fixed else Role.VULNERABLE
