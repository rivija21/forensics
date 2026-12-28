from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"    # Technical fingerprint (e.g., PDF version)
    LOW = "low"    # Toolchain / software version
    MEDIUM = "medium"  # Timezone offset, document GUID, edit history
    HIGH = "high"   # Direct PII (author name, OS username, local path)


@dataclass
class Finding:
    module: str # e.g., "files.pdf"
    artifact_type: str # e.g., "pdf.info.author"
    value: Any   # Extracted data
    severity: Severity
    source_location: str # Where in the target it was found (e.g., "/Info dictionary")
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AuditReport:
    target: str
    sha256: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "sha256": self.sha256,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
