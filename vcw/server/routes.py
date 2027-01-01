import tempfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

from vcw import __version__
from vcw.model.dataset.release import LayoutError
from vcw.model.server_api import Accepted, EvaluationState
from vcw.model.submission.prepared import Track
from vcw.server.queue import EvaluationQueue, NotFinished, SummariesOnly, Unknown
from vcw.utils.archive import ArchiveError

MAX_UPLOAD = 50 * 1024 * 1024
FORM_OVERHEAD = 64 * 1024  # what the rest of a submission's form adds to the archive it carries

router = APIRouter()


def _queue(request: Request) -> EvaluationQueue:
    """The queue `create_app` put on the application. Reading it here is what keeps a handler a function of its
    request alone, with the wiring in one place."""
    queue = request.app.state.queue
    if not isinstance(queue, EvaluationQueue):  # reachable only if this router is mounted on another app
        raise RuntimeError("the application was built without an evaluation queue")
    return queue


async def _save_upload(upload: UploadFile, dest: Path) -> None:
    """The archive as it comes, counted while it is written: the gate has checked the length the sender
    declared, and this is what was actually sent."""
    size = 0
    with open(dest, "wb") as f:
        while chunk := await upload.read(1 << 20):
            size += len(chunk)
            if size > MAX_UPLOAD:
                raise HTTPException(413, f"the archive is larger than {MAX_UPLOAD} bytes")
            f.write(chunk)


@router.get("/health")
def health(request: Request) -> dict:
    return {"status": "ok", "vcw": __version__, "release": _queue(request).service.release.name}


@router.post("/evaluations", status_code=202, response_model=Accepted)
async def submit(request: Request, task: str = Form(...), track: Optional[str] = Form(None),
                 submission: UploadFile = File(...)) -> Accepted:
    queue = _queue(request)
    if track is not None and track not in Track:
        raise HTTPException(400, f"track must be one of {Track.names()}")
    # In the store, so that the archive is unpacked on the filesystem the evaluation will be kept on, and is
    # gone again whether it was accepted, refused, or cut off halfway.
    with tempfile.TemporaryDirectory(dir=queue.service.store, prefix="upload.") as received:
        archive = Path(received) / "submission.tar.gz"
        await _save_upload(submission, archive)
        try:
            return Accepted(id=await run_in_threadpool(queue.submit, task, track, archive))
        except LayoutError:
            raise HTTPException(404, f"no task {task!r} in release {queue.service.release.name}") from None
        except ArchiveError as e:
            raise HTTPException(400, f"submission: {e}") from None


@router.get("/evaluations/{evaluation_id}", response_model=EvaluationState)
def status(evaluation_id: str, request: Request) -> EvaluationState:
    try:
        return _queue(request).state(evaluation_id)
    except Unknown as e:
        raise HTTPException(404, str(e)) from None


@router.get("/evaluations/{evaluation_id}/output")
def output(evaluation_id: str, request: Request) -> FileResponse:
    try:
        packed = _queue(request).output(evaluation_id)
    except Unknown as e:
        raise HTTPException(404, str(e)) from None
    except SummariesOnly as e:
        raise HTTPException(403, str(e)) from None
    except NotFinished as e:
        raise HTTPException(409, str(e)) from None
    return FileResponse(packed, media_type="application/gzip", filename=f"{evaluation_id}.tar.gz",
                        background=BackgroundTask(packed.unlink))
