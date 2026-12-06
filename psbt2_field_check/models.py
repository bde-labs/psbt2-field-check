from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Result:
    file: str
    encoding: Optional[str] = None
    version: Optional[int] = None
    inputs: Optional[int] = None
    outputs: Optional[int] = None
    maps_read: bool = False
    locktime: Optional[dict] = None
    locktime_status: str = 'not-computed'
    fatal: bool = False
    findings: list = field(default_factory=list)

    def add(self, location: str, check: str, severity: str, message: str) -> None:
        self.findings.append(dict(file=self.file, map=location, check_id=check, severity=severity, message=message))
