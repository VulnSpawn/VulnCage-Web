import os
from pathlib import Path
from typing import Optional

from vcw.cli.commands import doctor  # the host checks are the doctor's: this command asks it the two below
from vcw.utils.exits import EXIT_HOST, EXIT_OK
from vcw.cli.options import Dataset, settings_for, whole
from vcw.model.server_api import TOKEN_ENV
from vcw.utils.errors import InputError
from vcw.utils.settings import ROOT

STORE = "server"  # under the project directory, like the paths of the settings


def serve(dataset: Dataset, host: str, port: int, store: Optional[str], jobs: int, full_output: bool,
          config: Optional[str], concurrency: Optional[int]) -> int:
    import uvicorn  # both are slow to import and needed by this command alone

    from vcw.model.server_api import Service
    from vcw.server.app import create_app
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise InputError(f"set {TOKEN_ENV} to the token clients must present")
    jobs, port = whole("--jobs", jobs), whole("--port", port)
    cfg = settings_for(config, concurrency)
    release = dataset.open()
    doctor.require_images(release)
    if not doctor.host_can_score():
        return EXIT_HOST
    kept = ROOT / STORE if store is None else Path(str(store)).expanduser().absolute()
    app = create_app(Service(release, kept, cfg, token, jobs, full_output))
    uvicorn.run(app, host=str(host), port=port, log_level="info")
    return EXIT_OK
