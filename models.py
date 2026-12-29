from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List


@dataclass
class LogRecord:
    timestamp: datetime
    source_ip: str = ""
    username: str = ""
    action: str = ""
    result: str = ""
    status_code: str = ""
    process: str = ""
    raw: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    severity: str
    title: str
    description: str
    evidence: List[str]
    count: int = 1


@dataclass
class AnalysisResult:
    source: str
    record_count: int
    findings: List[Finding]
