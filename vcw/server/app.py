import logging
import secrets
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from vcw import __version__
from vcw.model.server_api import Service
from vcw.server.queue import EvaluationQueue
from vcw.server.routes import FORM_OVERHEAD, MAX_UPLOAD, router

log = logging.getLogger(__name__)

Next = Callable[[Request], Awaitable[Response]]


def _gate(token: str) -> Callable[[Request, Next], Awaitable[Response]]:
    """The token and the request size, checked before any of the body is read. The size is checked twice: here
    against the length the sender declares, and again in `routes` against what it actually sends."""
    async def gate(request: Request, call_next: Next) -> Response:
        if request.url.path != "/health":
            scheme, _, given = request.headers.get("authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not secrets.compare_digest(given.encode(), token.encode()):
                return JSONResponse({"detail": "missing or wrong token"}, status_code=401)
            if request.method == "POST":
                length = request.headers.get("content-length", "")
                if not length.isdigit():
                    return JSONResponse({"detail": "a Content-Length is required"}, status_code=411)
                if int(length) > MAX_UPLOAD + FORM_OVERHEAD:
                    return JSONResponse({"detail": f"the archive is larger than {MAX_UPLOAD} bytes"},
                                        status_code=413)
        return await call_next(request)
    return gate


def create_app(service: Service) -> FastAPI:
    """One application per `vcw serve`. Making the queue is what reads a store a stopped server left behind and
    records its unfinished evaluations lost, so that happens before the first request is answered."""
    queue = EvaluationQueue(service)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        await run_in_threadpool(queue.close)  # blocks until the evaluations under way have ended

    app = FastAPI(title="vcw scoring", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan)
    app.state.queue = queue
    app.middleware("http")(_gate(service.token))
    app.include_router(router)
    return app
