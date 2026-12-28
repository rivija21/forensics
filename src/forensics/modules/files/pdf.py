from __future__ import annotations

import hashlib
import re
from pathlib import Path
from pypdf import PdfReader

from forensics.core.schema import AuditReport, Finding, Severity

# Map standard PDF /Info keys to forensic severity tiers
INFO_SEVERITY_MAP: dict[str, Severity] = {
    "/Author": Severity.HIGH,
    "/Creator": Severity.LOW,
    "/Producer": Severity.LOW,
    "/CreationDate": Severity.MEDIUM,
    "/ModDate": Severity.MEDIUM,
    "/Title": Severity.INFO,
    "/Subject": Severity.INFO,
    "/Keywords": Severity.INFO,
}


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_pdf(file_path: str | Path) -> AuditReport:
    path = Path(file_path)
    raw_bytes = path.read_bytes()
    report = AuditReport(target=str(path), sha256=compute_sha256(path))

    # --- Raw byte inspection (Layer 3: Header & Incremental Updates) ---
    header_match = re.match(rb"%PDF-(\d+\.\d+)", raw_bytes[:32])
    if header_match:
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.header.version",
                value=header_match.group(1).decode("ascii"),
                severity=Severity.INFO,
                source_location="file header (bytes 0-32)",
            )
        )

    eof_count = raw_bytes.count(b"%%EOF")
    if eof_count > 1:
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.structure.incremental_updates",
                value=eof_count,
                severity=Severity.MEDIUM,
                source_location="raw byte stream",
                notes="Multiple %%EOF markers indicate incremental saves; earlier revisions may be recoverable.",
            )
        )

    # --- Structural parsing via pypdf ---
    reader = PdfReader(path)

    # Layer 1: /Info Dictionary
    if reader.metadata:
        for key, val in reader.metadata.items():
            if val is None or str(val).strip() == "":
                continue
            severity = INFO_SEVERITY_MAP.get(key, Severity.INFO)
            report.findings.append(
                Finding(
                    module="files.pdf",
                    artifact_type=f"pdf.info.{key.lstrip('/').lower()}",
                    value=str(val),
                    severity=severity,
                    source_location="/Info dictionary",
                )
            )

    # Layer 2: Raw XMP Metadata Stream
    root = reader.trailer.get("/Root")
    if root is not None:
        root_obj = root.get_object()
        if "/Metadata" in root_obj:
            xmp_stream = root_obj["/Metadata"].get_object()
            xmp_xml = xmp_stream.get_data().decode("utf-8", errors="replace")
            report.findings.append(
                Finding(
                    module="files.pdf",
                    artifact_type="pdf.xmp.raw_stream",
                    value=f"{len(xmp_xml)} bytes",
                    severity=Severity.MEDIUM,
                    source_location="/Root/Metadata stream",
                    notes="Unparsed XMP packet present; may contain DocumentID, InstanceID, and edit history.",
                )
            )

    return report
