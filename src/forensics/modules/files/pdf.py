from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

from forensics.core.schema import AuditReport, Finding, Severity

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

# Standard XMP namespaces (matched by URI via Clark notation, independent of prefix)
NS_RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
NS_XMP = "http://ns.adobe.com/xap/1.0/"
NS_XMPMM = "http://ns.adobe.com/xap/1.0/mm/"
NS_STEVT = "http://ns.adobe.com/xap/1.0/sType/ResourceEvent#"

XMP_SCALAR_TAGS: list[tuple[str, str, str, Severity]] = [
    (NS_XMP, "CreatorTool", "pdf.xmp.creator_tool", Severity.LOW),
    (NS_XMPMM, "DocumentID", "pdf.xmp.document_id", Severity.MEDIUM),
    (NS_XMPMM, "InstanceID", "pdf.xmp.instance_id", Severity.MEDIUM),
]

HISTORY_FIELDS = ("action", "when", "softwareAgent", "instanceID", "changed")
SUBSET_FONT_RE = re.compile(r"^[A-Z]{6}\+")


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_xmp_xml_root(xmp_text: str) -> ET.Element | None:
    """Isolate the <x:xmpmeta> or <rdf:RDF> root element from an XMP packet."""
    for pattern in (r"(<x:xmpmeta\b.*?</x:xmpmeta>)", r"(<rdf:RDF\b.*?</rdf:RDF>)"):
        match = re.search(pattern, xmp_text, flags=re.DOTALL)
        if match:
            return ET.fromstring(match.group(1))
    return ET.fromstring(xmp_text.strip())


def _parse_xmp(xmp_xml: str, report: AuditReport) -> None:
    try:
        root = _extract_xmp_xml_root(xmp_xml)
    except ET.ParseError as exc:
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.xmp.parse_error",
                value=str(exc),
                severity=Severity.INFO,
                source_location="/Root/Metadata stream",
                notes="Malformed XMP XML packet; manual raw inspection recommended.",
            )
        )
        return

    # 1. Scalar XMP tags: check both child elements and rdf:Description attributes
    for ns, local_name, artifact_type, severity in XMP_SCALAR_TAGS:
        clark_tag = f"{{{ns}}}{local_name}"
        values: list[str] = []

        for elem in root.iter(clark_tag):
            if elem.text and elem.text.strip():
                values.append(elem.text.strip())

        for desc in root.iter(f"{{{NS_RDF}}}Description"):
            attr_val = desc.attrib.get(clark_tag)
            if attr_val and attr_val.strip():
                values.append(attr_val.strip())

        for val in dict.fromkeys(values):  # Deduplicate while preserving order
            report.findings.append(
                Finding(
                    module="files.pdf",
                    artifact_type=artifact_type,
                    value=val,
                    severity=severity,
                    source_location="/Root/Metadata (XMP)",
                )
            )

    # 2. xmpMM:History sequence entries (stEvt:*)
    history_entries: list[dict[str, str]] = []
    for history_elem in root.iter(f"{{{NS_XMPMM}}}History"):
        for li in history_elem.iter(f"{{{NS_RDF}}}li"):
            entry: dict[str, str] = {}
            for field_name in HISTORY_FIELDS:
                clark_field = f"{{{NS_STEVT}}}{field_name}"
                # Check attribute form first, then child element form
                if clark_field in li.attrib and li.attrib[clark_field].strip():
                    entry[field_name] = li.attrib[clark_field].strip()
                else:
                    child = li.find(clark_field)
                    if child is not None and child.text and child.text.strip():
                        entry[field_name] = child.text.strip()
            if entry:
                history_entries.append(entry)

    if history_entries:
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.xmp.history",
                value=history_entries,
                severity=Severity.MEDIUM,
                source_location="/Root/Metadata (xmpMM:History)",
                notes=f"{len(history_entries)} historical edit event(s) recorded in XMP.",
            )
        )


def _collect_fonts_from_resources(
    resources: Any,
    fonts: set[str],
    visited_obj_ids: set[int],
) -> None:
    if isinstance(resources, IndirectObject):
        if resources.idnum in visited_obj_ids:
            return
        visited_obj_ids.add(resources.idnum)
        resources = resources.get_object()

    if not isinstance(resources, DictionaryObject):
        return

    # Direct /Font dictionary
    font_dict = resources.get("/Font")
    if font_dict is not None:
        font_dict = font_dict.get_object()
        if isinstance(font_dict, DictionaryObject):
            for font_ref in font_dict.values():
                font_obj = font_ref.get_object()
                if isinstance(font_obj, DictionaryObject):
                    base_font = font_obj.get("/BaseFont")
                    if base_font is not None:
                        fonts.add(str(base_font).lstrip("/"))

    # Recurse into Form XObjects (embedded vector blocks often carry their own fonts)
    xobjects = resources.get("/XObject")
    if xobjects is not None:
        xobjects = xobjects.get_object()
        if isinstance(xobjects, DictionaryObject):
            for xobj_ref in xobjects.values():
                if isinstance(xobj_ref, IndirectObject):
                    if xobj_ref.idnum in visited_obj_ids:
                        continue
                    visited_obj_ids.add(xobj_ref.idnum)
                xobj = xobj_ref.get_object()
                if isinstance(xobj, DictionaryObject) and xobj.get("/Subtype") == "/Form":
                    sub_res = xobj.get("/Resources")
                    if sub_res is not None:
                        _collect_fonts_from_resources(sub_res, fonts, visited_obj_ids)


def _extract_fonts(reader: PdfReader, report: AuditReport) -> None:
    fonts: set[str] = set()
    visited_obj_ids: set[int] = set()

    for page in reader.pages:
        resources = page.get("/Resources")
        if resources is not None:
            _collect_fonts_from_resources(resources, fonts, visited_obj_ids)

    if fonts:
        sorted_fonts = sorted(fonts)
        subset_count = sum(1 for name in sorted_fonts if SUBSET_FONT_RE.match(name))
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.structure.fonts",
                value=sorted_fonts,
                severity=Severity.LOW,
                source_location="page /Resources/Font",
                notes=(
                    f"{len(sorted_fonts)} unique font(s) extracted "
                    f"({subset_count} subsetted); font naming can fingerprint OS/toolchain."
                ),
            )
        )


def _extract_uris(reader: PdfReader, report: AuditReport) -> None:
    uri_pages: dict[str, list[int]] = {}

    for page_idx, page in enumerate(reader.pages, start=1):
        annots = page.get("/Annots")
        if annots is None:
            continue
        annots = annots.get_object()
        if not isinstance(annots, ArrayObject):
            continue

        for annot_ref in annots:
            annot = annot_ref.get_object()
            if not isinstance(annot, DictionaryObject):
                continue
            action = annot.get("/A")
            if action is None:
                continue
            action = action.get_object()
            if isinstance(action, DictionaryObject) and action.get("/S") == "/URI":
                uri_val = action.get("/URI")
                if uri_val is not None:
                    uri_str = str(uri_val).strip()
                    if uri_str:
                        uri_pages.setdefault(uri_str, [])
                        if page_idx not in uri_pages[uri_str]:
                            uri_pages[uri_str].append(page_idx)

    for uri, pages in sorted(uri_pages.items()):
        lower_uri = uri.lower()
        if lower_uri.startswith(("file:", "mailto:")):
            severity = Severity.HIGH
            notes = "Local file path or email address exposed in URI annotation."
        else:
            severity = Severity.INFO
            notes = "External URI link embedded in document annotations."

        page_list = ", ".join(str(p) for p in pages)
        report.findings.append(
            Finding(
                module="files.pdf",
                artifact_type="pdf.annotations.uri",
                value=uri,
                severity=severity,
                source_location=f"page(s) {page_list} /Annots",
                notes=notes,
            )
        )


def analyze_pdf(file_path: str | Path) -> AuditReport:
    path = Path(file_path)
    raw_bytes = path.read_bytes()
    report = AuditReport(target=str(path), sha256=compute_sha256(path))

    # Raw byte inspection: header & incremental updates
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

    reader = PdfReader(path)
    if reader.is_encrypted: #encryption exception
        try:
            reader.decrypt("")
        except Exception:
            report.findings.append(
                Finding(
                    module="files.pdf",
                    artifact_type="pdf.security.encrypted",
                    value=True,
                    severity=Severity.INFO,
                    source_location="file trailer /Encrypt",
                    notes="PDF is encrypted and cannot be parsed without a password.",
                )
            )
            return report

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

    # Layer 2: XMP Metadata Stream
    root = reader.trailer.get("/Root")
    if root is not None:
        root_obj = root.get_object()
        if "/Metadata" in root_obj:
            xmp_stream = root_obj["/Metadata"].get_object()
            xmp_xml = xmp_stream.get_data().decode("utf-8", errors="replace")
            _parse_xmp(xmp_xml, report)

    # Layer 4: Structural Fingerprints (Fonts & External URIs)
    _extract_fonts(reader, report)
    _extract_uris(reader, report)

    return report
