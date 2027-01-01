"""Plain records shared by every module."""
from dataclasses import dataclass, field

from .identity import Identity, group_name, ssh_name


@dataclass(frozen=True)
class Finding:
    """One observation. `view` is where we looked, `evidence` is what kind of proof it is."""
    view: str                   # code | config | endpoint | certificate | keystore | binary
    evidence: str               # linked | imported | called | configured | accepted | present
    identity: Identity
    file: str                   # path, or host:port for an endpoint
    line: int | None = None
    symbol: str = ""            # enclosing function, server block or probe name
    role: str | None = None     # server | client, for TLS settings in code
    unused: bool = False        # imported and never referenced
    security_use: bool = True   # False if the code says it is not for security

    @property
    def where(self):
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass(frozen=True)
class Protocol:
    """The words an administrator needs, which differ between TLS and SSH."""
    name: str
    setting: str                # the configuration line that holds the key exchange list
    needs: str                  # what supports ML-KEM
    call: object                # identity -> the name to write in that line
    block: str                  # where the setting goes if it is missing
    restart: str                # what to do when the running server does not follow its file
    record: str = ""            # extra words for the record command
    separator: str = ":"        # between two names in that line


PROTOCOLS = {
    "TLS": Protocol("TLS", "ssl_ecdh_curve", "OpenSSL 3.5 or later", group_name, "the server block at",
                    "Reload it, check that its OpenSSL is 3.5 or later, and check for another TLS terminator in front"),
    "SSH": Protocol("SSH", "KexAlgorithms", "OpenSSH 9.9 or later", ssh_name, "the sshd configuration at",
                    "Restart sshd, and check that its OpenSSH is 9.9 or later", " --ssh", ","),
}


def words_for(server, protocol):
    """A Kubernetes or Terraform file has its own words for the same setting."""
    return getattr(server, "words", None) or PROTOCOLS[protocol]


def too_old(server):
    """The library of this server, if we know that it cannot do ML-KEM."""
    library = getattr(server, "library", None)
    return library if library and library.post_quantum is False else None


@dataclass
class SourceResult:
    findings: list[Finding] = field(default_factory=list)
    listens: list[tuple[int, int]] = field(default_factory=list)    # (port, line)
    gaps: list[str] = field(default_factory=list)
    libraries: list = field(default_factory=list)                   # (library, file, line) named by an import
    programs: list = field(default_factory=list)                    # compiled programs among the source files
