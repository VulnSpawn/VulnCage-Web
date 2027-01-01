import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Optional

from vcw.cli.harbor import TEMPLATE
from vcw.model.dataset.release import LayoutError, Task
from vcw.prompt.auditor import SOURCE_ONLY
from vcw.utils.errors import HostError
from vcw.utils.files import write_json

WORK_AT = "/work"
AGENT_USER = "node"
CPUS, MEMORY_MB = 8, 16384
INSTRUCTION_FILES = ("CLAUDE.md", "AGENTS.md")
PROXY_IP = "127.0.0.2"
CA_PAIR = "mitmproxy-ca.pem"  # the name mitmproxy reads its key and certificate from
CA_CERT = "vcw-ca.crt"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
GITHUB_HOSTS = ("github.com", "raw.githubusercontent.com", "codeload.github.com", "api.github.com")
REPO_AT = (("github.com", "/"), ("raw.githubusercontent.com", "/"), ("codeload.github.com", "/"),
           ("api.github.com", "/repos/"))
ADVISORY_PATHS = (("github.com", "/advisories"), ("api.github.com", "/advisories"))
DROPPED_HOSTS = (
    "nvd.nist.gov", "services.nvd.nist.gov", "cve.org", "www.cve.org", "cveawg.mitre.org", "cve.mitre.org",
    "osv.dev", "api.osv.dev", "security.snyk.io", "snyk.io", "cvedetails.com", "www.cvedetails.com",
    "vulners.com", "vuldb.com", "www.exploit-db.com", "exploit-db.com", "www.opencve.io", "app.opencve.io",
    "huntr.com", "www.tenable.com", "advisories.gitlab.com",
    "google.com", "www.google.com", "bing.com", "www.bing.com", "duckduckgo.com", "html.duckduckgo.com",
    "lite.duckduckgo.com", "search.brave.com", "yandex.com", "www.baidu.com", "search.yahoo.com",
)
_GITHUB = re.compile(r"^(?:https?://|git@)github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$", re.I)


@dataclass(frozen=True)
class NetworkBlock:
    """What keeps the agent from looking the answers up: the hosts it may not reach, and a proxy in front of GitHub
    that refuses the application's own repository and the advisories."""
    repo: str
    slug: str = field(init=False)

    def __post_init__(self) -> None:
        m = _GITHUB.match(self.repo.strip())
        if not m:
            raise LayoutError(f"{self.repo}: not a GitHub repository; blocking knows GitHub only (use --open-network)")
        object.__setattr__(self, "slug", f"{m.group(1)}/{m.group(2)}".lower())

    @property
    def rules(self) -> list[list[str]]:
        return [[host, before + self.slug] for host, before in REPO_AT] + [list(p) for p in ADVISORY_PATHS]

    @staticmethod
    def hosts() -> str:
        lines = ["# The agent's /etc/hosts (read-only). GitHub goes to the sandbox's proxy; the rest is dropped.",
                 "127.0.0.1 localhost", "::1 localhost"]
        lines += [f"{PROXY_IP} {h}" for h in GITHUB_HOSTS]
        lines += [f"0.0.0.0 {h}" for h in DROPPED_HOSTS]
        return "\n".join(lines) + "\n"

    @staticmethod
    def openssl() -> str:
        found = shutil.which("openssl")
        if found is None:
            raise LayoutError("openssl is not installed: blocking needs it to make the proxy's certificate "
                              "(install it, or use --open-network)")
        return found

    @staticmethod
    def make_ca(proxy_dir: Path, cert: Path) -> None:
        openssl = NetworkBlock.openssl()
        with tempfile.TemporaryDirectory() as tmp:
            key, crt = Path(tmp) / "key.pem", Path(tmp) / "cert.pem"
            done = subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-keyout", str(key),
                 "-out", str(crt), "-subj", "/CN=vcw evaluation sandbox",
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                capture_output=True, text=True)
            if done.returncode != 0:
                raise HostError(f"openssl could not make the proxy's certificate: {done.stderr.strip()[-300:]}")
            text = crt.read_text(encoding="utf-8")
            (Path(proxy_dir) / CA_PAIR).write_text(key.read_text(encoding="utf-8") + text, encoding="utf-8")
            Path(cert).write_text(text, encoding="utf-8")

    def write(self, env: Path) -> None:
        proxy = env / "proxy"
        proxy.mkdir()
        write_json(proxy / "blocked.json", self.rules)
        TEMPLATE.copy("environment/proxy/block.py", proxy / "block.py")
        self.make_ca(proxy, env / CA_CERT)
        (env / "hosts").write_text(self.hosts(), encoding="utf-8")
        (env / ".dockerignore").write_text("proxy\nhosts\ndocker-compose.yaml\n", encoding="utf-8")


@dataclass(frozen=True)
class AgentEnvironment:
    """The task's environment/: the agent's container with the application's source, and, when blocking, its
    network kept from the answers."""
    task: Task
    blocking: bool
    repo_cache: Optional[Path] = None

    @cached_property
    def block(self) -> Optional[NetworkBlock]:
        return NetworkBlock(self.task.repo) if self.blocking else None

    def check(self) -> None:
        if self.block:
            self.block.openssl()

    def write(self, env: Path, context: dict[str, Any]) -> None:
        work = env / "work"
        work.mkdir(parents=True)
        self.task.source_tree(self.repo_cache, work / "src")
        for name in INSTRUCTION_FILES:
            (work / name).write_text(SOURCE_ONLY, encoding="utf-8")
        for name in ("Dockerfile", "docker-compose.yaml"):
            TEMPLATE.render(f"environment/{name}", env / name, context)
        if self.block:
            self.block.write(env)
