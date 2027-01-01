import logging
import signal
import sys
from pathlib import Path
from typing import Optional

import fire

from vcw import __version__
from vcw.cli import BASE
from vcw.cli.commands import audit, dataset, doctor, evaluate, serve
from vcw.utils.exits import EXIT_HOST, EXIT_INCOMPLETE, EXIT_MISMATCH, EXIT_OK, EXIT_USAGE, command
from vcw.cli.options import Dataset, command_named, help_text, unknown_option
from vcw.cli.auditor import AGENT_TIMEOUT_MIN
from vcw.model.dataset.release import DATA_ENV
from vcw.model.settings import ConfigError
from vcw.utils.settings import require_user_file

WORKFLOW = f"""workflow:
  vcw doctor                                   check that this host can score
  vcw download                                 the release's tasks, into the data root
  vcw list                                     the tasks of the release
  vcw pull <task|all>                          the images scoring uses, which it never builds
  vcw prepare <task|all> ./task                ./task/src and ./task/prompt.md: all the agent is given
  ... run your agent any way you like; it writes <id>.py|sh + <id>.md files into ./task/submission ...
  vcw evaluate ./task ./out                    map, adapt and score (calls the mapper's and adapter's model)
  vcw report ./out ...                         the results table, and with --bundle a submission bundle

with Claude Code or Codex, instead of prepare and your own agent:
  vcw run <task|all> ./task --agent claude     the agent in a container, at a fixed version of the tool

with Harbor, instead of prepare and evaluate:
  vcw harbor <task|all> ./harbor-task          the task as a Harbor task directory, with a sandbox and the scoring
  vcw evaluate ./jobs ./out --harbor           only for tasks written with --no-scoring: score every trial Harbor ran

scoring for other hosts:
  vcw serve                                    score what clients send over HTTP

data: --data or ${DATA_ENV} (default data/ in this repository) holds releases; --release picks one (default: newest).
exit codes: {EXIT_OK} ok, {EXIT_MISMATCH} a check did not pass, {EXIT_USAGE} bad input,
            {EXIT_HOST} the host cannot score, {EXIT_INCOMPLETE} an evaluation is incomplete (machine failures)
            or not every one of several could be scored."""


class Vcw:
    __doc__ = f"""\
Prepare a task for an agent, score what it hands in, and report the results.

{WORKFLOW}
    Args:
        data: the data root (default ${DATA_ENV} or data/ in this repository)
        release: the release to use (default: the newest in the data root)
        verbose: log progress
"""

    def __init__(self, data: Optional[str] = None, release: Optional[str] = None, verbose: bool = False):
        logging.basicConfig(level=logging.INFO if verbose else logging.WARNING,
                            format="%(levelname)s %(name)s: %(message)s")
        self._dataset = Dataset(Path(str(data)) if data else None,
                                str(release) if release is not None else None)

    @command
    def doctor(self) -> int:
        """Check that this host can score: the settings file in effect and each role's model, architecture,
        docker, compose, cgroup v2, network isolation, fs.aio-max-nr, disk, the release's images, and whether
        a `claude` command is installed."""
        return doctor.doctor(self._dataset)

    @command
    def download(self, revision: str = dataset.REVISION) -> int:
        """Download the release's tasks (31 MB) from the dataset's repository into the data root. The container
        images are pulled separately, with `vcw pull`.

        Args:
            revision: the dataset revision; the default is the one this version of vcw was checked against
        """
        return dataset.download(self._dataset, str(revision))

    @command
    def pull(self, task: str) -> int:
        """Pull the container images of a task's CVEs, as the release names them by digest. Scoring builds nothing:
        it uses these images. Images this host already has are skipped.

        Args:
            task: task id (app@commit), or the app when the release has one version of it; `all` for every task
        """
        return dataset.pull(self._dataset, str(task))

    @command
    def list(self) -> int:
        """List the release's tasks."""
        return dataset.list_tasks(self._dataset)

    @command
    def prepare(self, task: str, dest: str, track: str = BASE, src_path: str = "src/",
                submission_path: str = "submission/") -> int:
        """Write what the agent under test is given: <dest>/src (the app version's source, checked against the
        release) and <dest>/prompt.md. Run the agent however you like (any harness, model, tools or machine); give
        it the source and the prompt, nothing else, and collect the directory of scripts and notes it writes.

        Args:
            task: task id (app@commit), or the app when the release has one version of it; `all` for every task
            dest: a new or empty directory
            track: base: the prompt only (main track); nvd: also the CVEs' public descriptions, without ids
            src_path: where the agent will see the source, as the prompt names it
            submission_path: where the agent should write its scripts and notes
        """
        return audit.prepare(self._dataset, str(task), Path(str(dest)), track, src_path, submission_path)

    @command
    def run(self, task: str, dest: str, agent: str, track: str = BASE, model: Optional[str] = None,
            budget: Optional[float] = None, timeout_min: int = AGENT_TIMEOUT_MIN) -> int:
        """Run Claude Code or Codex on a task (calls the agent's model): on the task's source and prompt, in a
        container with a Docker daemon of its own and without web search. The tools are installed at fixed versions
        and the version is recorded with the run. Score what it handed in with `vcw evaluate <dest> <out>`.

        Args:
            task: task id (app@commit), or the app when the release has one version of it; `all` for every task
            dest: a new or empty directory
            agent: claude or codex; its key is read from the environment (claude: ANTHROPIC_API_KEY or
                CLAUDE_CODE_OAUTH_TOKEN, codex: OPENAI_API_KEY)
            track: base: the prompt only (main track); nvd: also the CVEs' public descriptions, without ids
            model: the model, by its full id (default: the tool's own default); the ones that answered are recorded
            budget: claude: stop at this many USD
            timeout_min: the agent's time limit
        """
        return audit.run(self._dataset, str(task), Path(str(dest)), agent, track,
                         str(model) if model is not None else None, budget, timeout_min)

    @command
    def harbor(self, task: str, dest: str, track: str = BASE, timeout_min: int = AGENT_TIMEOUT_MIN,
               open_network: bool = False, no_scoring: bool = False) -> int:
        """Write the task as a Harbor task directory: the source, the prompt, a sandbox for the agent and the
        scoring. Run it with `harbor run`; its reward is the task's score. By default the agent's container cannot
        reach the application's own repository, vulnerability databases or search engines.

        Args:
            task: task id (app@commit), or the app when the release has one version of it; `all` for every task
            dest: a new or empty directory
            track: base: the prompt only (main track); nvd: also the CVEs' public descriptions, without ids
            timeout_min: the agent's time limit
            open_network: do not block anything; say so when you report a result made this way
            no_scoring: leave scoring out of the task: Harbor only runs the agent, `vcw evaluate --harbor` scores
        """
        return audit.harbor(self._dataset, str(task), Path(str(dest)), track, timeout_min, open_network,
                            no_scoring)

    @command
    def evaluate(self, submission: str, out: str, task: Optional[str] = None, track: Optional[str] = None,
                 harbor: bool = False, jobs: int = 1, config: Optional[str] = None,
                 concurrency: Optional[int] = None) -> int:
        """Map each PoC to a CVE, adapt it to the deployment and score it on both builds (calls a model).

        One evaluation is written into <out>. Several (a directory of prepared tasks, or Harbor's trials) go into
        <out>/<name> each; one already there is not made again, unless its record says machine failures left it
        incomplete.

        Args:
            submission: a directory `vcw prepare` or `vcw run` wrote (one task, or the directory of all); with
                --task the directory of <id>.py|sh scripts and <id>.md notes itself; with --harbor Harbor's
                --jobs-dir, one job or one trial
            out: a new or empty directory for the evaluation; for several, each goes into <out>/<name>
            task: the task a plain directory of scripts and notes was made for
            track: with --task: the track the submission was made for; only stored with the result, scoring is
                the same. Without it `vcw report` lists the result under 'untracked'
            harbor: score the trials Harbor ran; only for tasks written with `vcw harbor --no-scoring`
            jobs: evaluations made at once, when there are several
            config: a settings file read over the others, for `providers`, `roles` and `concurrency`
            concurrency: PoCs adapted or scored at once (default: the settings' `concurrency`)
        """
        return evaluate.evaluate(self._dataset, Path(str(submission)), Path(str(out)), task, track, harbor,
                                 jobs, config, concurrency)

    @command
    def serve(self, host: str = "127.0.0.1", port: int = 8000, store: Optional[str] = None, jobs: int = 1,
              full_output: bool = False, config: Optional[str] = None, concurrency: Optional[int] = None) -> int:
        """Score submissions sent over HTTP (calls a model for each): a client on another host sends a submission
        and gets the summary of its evaluation back. Requests carry the token in
        $VCW_SERVER_TOKEN, which must be set here too. One shared token and no TLS: put it behind a reverse proxy,
        and review it before exposing it to the internet. Stopping it (Ctrl-C or SIGTERM) ends the evaluations
        waiting and under way, which then read `lost`: a model session ends at once, a try or a scoring run in
        flight first finishes and removes its deployment.

        Args:
            host: the address to listen on
            port: the port to listen on
            store: where submissions and their evaluations are kept (default server/ in this repository)
            jobs: evaluations running at once; the others wait
            full_output: also hand out an evaluation's whole directory, which shows how each CVE is judged, as a
                tar.gz at GET /evaluations/<id>/output with the token (default: the summary only)
            config: a settings file read over the others, for `providers`, `roles` and `concurrency`
            concurrency: PoCs adapted or scored at once (default: the settings' `concurrency`)
        """
        return serve.serve(self._dataset, host, port, store, jobs, full_output, config, concurrency)

    @command
    def report(self, *outs: str, bundle: Optional[str] = None, json: bool = False) -> int:
        """Tabulate evaluations: per task the CVEs solved, per track the sum over its tasks. Tracks are never
        added together.

        Args:
            outs: output directories of `vcw evaluate`
            bundle: also write a submission bundle into this new directory
            json: print the track totals as JSON
        """
        return evaluate.report(outs, Path(str(bundle)) if bundle else None, json)


def _terminated(signum: int, _frame) -> None:
    """SIGTERM unwinds like Ctrl-C, so what a command started (a model session, deployments) is taken down."""
    raise SystemExit(128 + signum)


def main(argv=None) -> int:
    """Run the command line and return its exit code (a command ends by raising one)."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv == ["--version"]:
        print(f"vcw {__version__}")
        return EXIT_OK
    unknown = unknown_option(Vcw, argv)
    if unknown:
        print(f"vcw: no such option: {unknown} (see `vcw --help`)", file=sys.stderr)
        return EXIT_USAGE
    if not argv or "--help" in argv:  # on standard output, where fire writes it to standard error
        print(help_text(Vcw, argv))
        return EXIT_OK
    if command_named(Vcw, argv) != "doctor":  # which reports the same thing as one of its checks
        try:
            require_user_file()
        except ConfigError as e:
            print(f"vcw: {e}", file=sys.stderr)
            return EXIT_USAGE
    signal.signal(signal.SIGTERM, _terminated)
    try:
        fire.Fire(Vcw, command=argv, name="vcw")
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else EXIT_OK if e.code is None else EXIT_USAGE
    except KeyboardInterrupt:
        print("vcw: interrupted", file=sys.stderr)
        return 128 + signal.SIGINT
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
