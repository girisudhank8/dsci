"""Plain records shared by every module."""
from dataclasses import dataclass, field

from .identity import Identity


@dataclass(frozen=True)
class Finding:
    """One observation. `view` is where we looked, `evidence` is what kind of proof it is."""
    view: str                   # code | config | endpoint | certificate
    evidence: str               # linked | called | configured | accepted | present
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


@dataclass
class SourceResult:
    findings: list[Finding] = field(default_factory=list)
    listens: list[tuple[int, int]] = field(default_factory=list)    # (port, line)
    gaps: list[str] = field(default_factory=list)
