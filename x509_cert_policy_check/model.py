from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Report:
    artifacts: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def add(self, index: int, severity: str, code: str, field: str, message: str) -> None:
        self.findings.append(dict(artifact_index=index, severity=severity, code=code, field=field, message=message))
