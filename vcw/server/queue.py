import logging
import shutil
import threading
import uuid
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from vcw.core.evaluation import evaluation
from vcw.model.evaluation import EvaluationArgs
from vcw.model.records.eval import EvalRecord
from vcw.model.records.output_dir import Run
from vcw.model.server_api import UNFINISHED, Ended, EvaluationResult, EvaluationState, Service, Status
from vcw.model.submission.prepared import Track
from vcw.model.submission.submission import SubmissionError
from vcw.server.store import StoredEvaluation
from vcw.utils.archive import pack, unpack_apart
from vcw.utils.errors import Stopped, VcwError
from vcw.utils.files import Unreadable, now

log = logging.getLogger(__name__)


class Unknown(VcwError):
    """No evaluation of that id."""


class NotFinished(VcwError):
    """The whole output of an evaluation that has not finished."""


class SummariesOnly(VcwError):
    """The whole output, from a server started to hand out summaries only."""


def _reap(future: "Future[None]") -> None:
    """Nothing else reads the pool's futures, so whatever the worker did not handle is said here instead of
    being dropped. `Stopped` is how an evaluation is ended on shutdown, not a failure."""
    try:
        future.result()
    except Stopped:
        pass
    except CancelledError:  # it was still waiting when the server stopped; the next `_mark_lost` records it
        log.info("an evaluation that had not started was cancelled by the shutdown")
    except BaseException:
        log.exception("a scoring worker ended unexpectedly")


class EvaluationQueue:
    """The pool, the stop event and the store, which only this owns. One of these is made per server and
    `close` ends it; everything it answers with is a model, never a path or a dict of the store's."""

    def __init__(self, service: Service) -> None:
        self.service = service
        self._pool = ThreadPoolExecutor(max_workers=service.jobs)
        self._stop = threading.Event()
        service.store.mkdir(parents=True, exist_ok=True)
        self._mark_lost()

    def submit(self, task: str, track: Optional[str], archive: Path) -> str:
        """Queue a submission for scoring and return its id. Raises LayoutError for an unknown task and ArchiveError
        for an untrusted archive; on any failure nothing of the submission is kept."""
        task_id = self.service.release.find_task(task).task_id
        stored = StoredEvaluation.made(self.service.store, uuid.uuid4().hex)
        try:
            unpack_apart(archive, stored.submission)
        except BaseException:
            shutil.rmtree(stored.home, ignore_errors=True)
            raise
        stored.write(EvaluationState(id=stored.id, status=Status.QUEUED, task_id=task_id, track=track,
                                     submitted=now()))
        self._pool.submit(self._score, stored, task, track).add_done_callback(_reap)
        return stored.id

    def state(self, evaluation_id: str) -> EvaluationState:
        """What the sender is told of an evaluation. The score is read from the output directory and only for
        one that is done: it is what the evaluation wrote, not a second record kept beside it."""
        stored = self._found(evaluation_id)
        state = stored.read()
        if state.status != Status.DONE:
            return state
        return state.model_copy(update={"result": EvaluationResult.of(Run(stored.out).load(EvalRecord))})

    def output(self, evaluation_id: str) -> Path:
        """The whole output directory of a finished evaluation, packed. The caller removes the archive."""
        stored = self._found(evaluation_id)
        if not self.service.full_output:
            raise SummariesOnly("this server hands out summaries only")
        if stored.read().status != Status.DONE:
            raise NotFinished("the evaluation is not finished")
        return pack(stored.out, stored.home / f"out.{uuid.uuid4().hex}.tar.gz")

    def close(self) -> None:
        """The evaluations waiting and under way end, and read `lost`. Blocks, so the server calls it off its
        event loop."""
        log.info("stopping the evaluations waiting and under way")
        self._pool.shutdown(wait=False, cancel_futures=True)  # first, or a worker freed by `stop` starts the next
        self._stop.set()
        self._pool.shutdown()
        self._mark_lost()

    def _found(self, evaluation_id: str) -> StoredEvaluation:
        stored = StoredEvaluation.opened(self.service.store, evaluation_id)
        if stored is None:
            raise Unknown("no such evaluation")
        return stored

    def _mark_lost(self) -> int:
        """Mark every unfinished evaluation lost and return how many. An unreadable state is logged and skipped, so
        one bad file never stops the server from starting."""
        lost = 0
        for stored in StoredEvaluation.all_in(self.service.store):
            try:
                state = stored.read()
            except (Unreadable, ValueError):
                log.warning("evaluation %s: its stored state cannot be read; it is skipped and left as it is",
                            stored.id)
                continue
            if state.status in UNFINISHED:
                stored.write(state.model_copy(update={"status": Status.LOST}))
                lost += 1
        return lost

    def _score(self, stored: StoredEvaluation, task: str, track: Optional[str]) -> None:
        """Never raises an Exception, since nothing reads its future. `Stopped` passes through, leaving the state
        `running` for the next `_mark_lost`."""
        try:
            running = stored.write(stored.read().model_copy(update={"status": Status.RUNNING,
                                                                    "started": now()}))
            stored.write(self._outcome(stored, task, track).applied_to(running, finished=now()))
        except Exception:  # reading or writing the state itself, which is where the outcome would have been recorded
            log.exception("evaluation %s: its state could not be kept", stored.id)
            self._mark_failed(stored, "the server could not score it")

    def _outcome(self, stored: StoredEvaluation, task: str, track: Optional[str]) -> Ended:
        """How the evaluation ended. Anything but the submission's own fault may name this host's paths or how a
        CVE is judged, so only its type travels and the rest stays in the log."""
        try:
            evaluation.Evaluation(EvaluationArgs(
                self.service.release, self.service.release.find_task(task), stored.submission, stored.out,
                self.service.cfg, Track.of(track) if track is not None else None, stop=self._stop)).run()
            return Ended(Status.DONE)
        except SubmissionError as e:  # the submission's own fault: its sender can act on the message
            return Ended(Status.FAILED, str(e))
        except Exception as e:
            log.exception("evaluation %s failed", stored.id)
            return Ended(Status.FAILED, f"the server could not score it ({type(e).__name__})")

    def _mark_failed(self, stored: StoredEvaluation, why: str) -> None:
        """Best-effort write of a failed state; logs instead of raising. Writes every field, since a state missing
        one would make every later request a 500."""
        try:
            was = stored.read().model_dump(mode="json", exclude_unset=True)
        except Exception:  # the state file is what the caller could not read or write
            was = {}
        try:
            stored.write(EvaluationState(id=stored.id, status=Status.FAILED, why=why, finished=now(),
                                         result=None, track=was.get("track"), started=was.get("started"),
                                         task_id=str(was.get("task_id") or ""),  # "": not even the task is known
                                         submitted=str(was.get("submitted") or now())))
        except Exception:
            log.exception("evaluation %s: its state says %s until `vcw serve` starts again and marks it lost",
                          stored.id, Status.QUEUED)
