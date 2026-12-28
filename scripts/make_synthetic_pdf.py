from pathlib import Path
from pypdf import PdfWriter

out_path = Path("data/synthetic/sample_basic.pdf")
writer = PdfWriter()
writer.add_blank_page(width=612, height=792)
writer.add_metadata(
    {
        "/Author": "testuser",
        "/Creator": "SyntheticGenerator 1.0",
        "/Producer": "ForensicLab-Test",
        "/CreationDate": "D:20260101120000+00'00'",
        "/Title": "Controlled Forensic Fixture",
    }
)

with out_path.open("wb") as f:
    writer.write(f)

print(f"Created {out_path}")
