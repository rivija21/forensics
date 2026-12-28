from pathlib import Path

from forensics.core.schema import Severity
from forensics.modules.files.pdf import analyze_pdf

SYNTHETIC_DIR = Path("data/synthetic")


def _index_by_type(report) -> dict[str, list]:
    indexed: dict[str, list] = {}
    for finding in report.findings:
        indexed.setdefault(finding.artifact_type, []).append(finding)
    return indexed


def test_basic_pdf_info_and_header():
    pdf_path = SYNTHETIC_DIR / "sample_basic.pdf"
    report = analyze_pdf(pdf_path)
    findings = _index_by_type(report)

    assert len(report.sha256) == 64
    assert "pdf.header.version" in findings

    author = findings["pdf.info.author"][0]
    assert author.value == "testuser"
    assert author.severity == Severity.HIGH

    creator = findings["pdf.info.creator"][0]
    assert creator.value == "SyntheticGenerator 1.0"
    assert creator.severity == Severity.LOW

    creation_date = findings["pdf.info.creationdate"][0]
    assert creation_date.severity == Severity.MEDIUM


def test_rich_pdf_xmp_fonts_and_uris():
    pdf_path = SYNTHETIC_DIR / "sample_rich.pdf"
    report = analyze_pdf(pdf_path)
    findings = _index_by_type(report)

    # XMP scalar tags
    assert findings["pdf.xmp.creator_tool"][0].value == "SyntheticAuthor 2.4 (Linux)"
    assert (
        findings["pdf.xmp.document_id"][0].value
        == "xmp.did:11111111-2222-3333-4444-555555555555"
    )
    assert (
        findings["pdf.xmp.instance_id"][0].value
        == "xmp.iid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    )

    # XMP history sequence (both attribute-form and child-element-form entries)
    history = findings["pdf.xmp.history"][0].value
    assert len(history) == 2
    assert history[0]["action"] == "created"
    assert history[1]["action"] == "saved"

    # Fonts
    fonts_finding = findings["pdf.structure.fonts"][0]
    assert fonts_finding.value == ["ABCDEF+Calibri-Bold", "Helvetica"]
    assert "1 subsetted" in fonts_finding.notes

    # URI annotations & severity escalation
    uris = {f.value: f for f in findings["pdf.annotations.uri"]}
    assert uris["https://example.org/forensic-test"].severity == Severity.INFO
    assert uris["mailto:testuser@example.invalid"].severity == Severity.HIGH


def test_incremental_update_detection(tmp_path: Path):
    src_bytes = (SYNTHETIC_DIR / "sample_basic.pdf").read_bytes()
    modified_pdf = tmp_path / "incremental.pdf"
    modified_pdf.write_bytes(src_bytes + b"\n%%EOF\n")

    report = analyze_pdf(modified_pdf)
    findings = _index_by_type(report)

    inc = findings["pdf.structure.incremental_updates"][0]
    assert inc.value >= 2
    assert inc.severity == Severity.MEDIUM
