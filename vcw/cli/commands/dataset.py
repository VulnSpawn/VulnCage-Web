import subprocess
from pathlib import Path

from huggingface_hub import snapshot_download

from vcw.cli import ALL
from vcw.cli.options import Dataset
from vcw.core.oracle import task_images, unresolved
from vcw.utils.exits import EXIT_HOST, EXIT_OK
from vcw.utils.settings import get_settings


DATASET_REPO = "VulnSpawn/VulnCage-Web"
REVISION = "c195f59e4adc925cb034b8f3f09dcfc30d8257be"  # the release as it was verified


def download(dataset: Dataset, revision: str) -> int:
    dest = Path(dataset.data or get_settings().paths.data).expanduser()
    dest.mkdir(parents=True, exist_ok=True)
    snapshot_download(DATASET_REPO, repo_type="dataset", revision=str(revision), local_dir=dest)
    print(f"{dest}\nnext: vcw list, then vcw pull <task|all> for the images of the tasks you want to score")
    return EXIT_OK


def pull(dataset: Dataset, task: str) -> int:
    """Only the images this host lacks are pulled, so a second run after a failure goes on where the first stopped."""
    release = dataset.open()
    tasks = release.tasks() if task == ALL else [release.find_task(task)]
    refs = task_images(release.use_table, [cve for t in tasks for cve in t.members])
    missing = unresolved(refs)
    print(f"{len(refs)} images for {len(tasks)} task(s); {len(refs) - len(missing)} already on this host")
    failed = []
    for n, ref in enumerate(missing, 1):
        print(f"[{n}/{len(missing)}] {ref}", flush=True)
        if subprocess.run(["docker", "pull", "--quiet", ref], stdout=subprocess.DEVNULL).returncode != 0:
            failed.append(ref)  # docker has said why on standard error
    if failed:
        print(f"{len(failed)} of {len(missing)} images could not be pulled, e.g. {failed[0]}; run this again")
        return EXIT_HOST
    return EXIT_OK


def list_tasks(dataset: Dataset) -> int:
    release = dataset.open()
    listed = release.tasks()
    print(f"release {release.name}: {len(listed)} tasks, {sum(len(t.members) for t in listed)} CVEs\n")
    print(f"{'task':<34} {'CVEs':>4}  repository")
    for t in listed:
        print(f"{t.task_id:<34} {len(t.members):>4}  {t.repo}")
    return EXIT_OK
