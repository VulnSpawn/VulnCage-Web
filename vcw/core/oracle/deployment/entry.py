import socket
import ssl
from dataclasses import dataclass

from vcw.core.oracle.declaration.oracle import Entry
from vcw.core.oracle.sandbox.containers import Scheme
from vcw.utils import docker_compose
from vcw.utils.errors import Code, SetupError


class EntryError(SetupError, RuntimeError):
    pass


@dataclass(frozen=True)
class EntryInfo:
    service: str
    port: int
    host_port: int
    scheme: Scheme

    @property
    def host_url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.host_port}"


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def speaks_tls(host_port: int, timeout: float = 5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", host_port), timeout) as raw:
            with _tls_context().wrap_socket(raw, server_hostname="localhost"):
                return True
    except (ssl.SSLError, OSError):
        return False


def speaks_http(host_port: int, tls: bool = False, timeout: float = 10) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", host_port), timeout) as raw:
            if tls:
                ctx = _tls_context()
                ctx.set_alpn_protocols(["h2", "http/1.1"])
                s = ctx.wrap_socket(raw, server_hostname="localhost")
                if s.selected_alpn_protocol() == "h2":  # HTTP/2 over TLS (gRPC with TLS, too)
                    return True
            else:
                s = raw
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            head = b""
            while len(head) < 5:
                chunk = s.recv(5 - len(head))
                if not chunk:
                    break
                head += chunk
    except (ssl.SSLError, OSError):
        return False
    return head == b"HTTP/"


def find_entry(project: docker_compose.Project, entry: Entry) -> EntryInfo:
    ports = docker_compose.published_ports(project.config())
    if (entry.service, entry.port) not in ports:
        raise EntryError(Code.ENTRY_NOT_PUBLISHED, f"entry {entry.service}:{entry.port} is not a published TCP port "
                         f"({ports or 'none'})")
    host_port = project.published_port(entry.service, entry.port)
    return EntryInfo(entry.service, entry.port, host_port, entry.protocol)


def answers(protocol: Scheme, host_port: int) -> bool:
    if protocol == "https":
        return speaks_tls(host_port) and speaks_http(host_port, tls=True)
    return speaks_http(host_port)
