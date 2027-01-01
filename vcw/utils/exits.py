import functools
import sys

from vcw.utils.errors import InputError, VcwError

EXIT_OK = 0
EXIT_MISMATCH = 1  # a check ran and did not pass: doctor found a failing requirement
EXIT_USAGE = 2  # bad arguments, or data, config or a submission that cannot be used
EXIT_HOST = 3  # the host cannot score (see `vcw doctor`), or a machine failure stopped the command
# evaluate finished, but machine failures left part unscored: the score is a lower bound. Also when one of
# several evaluations was skipped, failed or is incomplete.
EXIT_INCOMPLETE = 4

# bad input: what the user can fix by changing an argument, the data, the config or the submission
INPUT_ERRORS = (InputError, FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError)
# anything else this package raises on purpose, or the OS: not the input's
MACHINE_ERRORS = (VcwError, OSError)


def command(fn):
    """A command's return value is the exit code, and what it raises becomes a one-line message."""
    @functools.wraps(fn)
    def run(*args, **kwargs):
        try:
            code = fn(*args, **kwargs)
        except INPUT_ERRORS as e:  # a missing directory, a bad config or submission
            print(f"vcw {fn.__name__}: {e}", file=sys.stderr)
            code = EXIT_USAGE
        except MACHINE_ERRORS as e:  # docker or git failed, an unreachable repository
            print(f"vcw {fn.__name__}: machine failure: {type(e).__name__}: {e}", file=sys.stderr)
            code = EXIT_HOST
        sys.exit(code)
    return run
