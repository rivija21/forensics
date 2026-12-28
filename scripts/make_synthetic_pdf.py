from pathlib import Path
from pypdf import PdfWriter
from pypdf.annotations import Link
from pypdf.generic import DictionaryObject, NameObject, StreamObject

XMP_PACKET = b"""<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
    <rdf:Description rdf:about=""
        xmlns:xmp="http://ns.adobe.com/xap/1.0/"
        xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"
        xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#"
        xmp:CreatorTool="SyntheticAuthor 2.4 (Linux)">
      <xmpMM:DocumentID>xmp.did:11111111-2222-3333-4444-555555555555</xmpMM:DocumentID>
      <xmpMM:InstanceID>xmp.iid:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</xmpMM:InstanceID>
      <xmpMM:History>
        <rdf:Seq>
          <rdf:li stEvt:action="created"
                  stEvt:when="2026-01-01T10:00:00Z"
                  stEvt:softwareAgent="SyntheticAuthor 2.4"
                  stEvt:instanceID="xmp.iid:00000000-0000-0000-0000-000000000001"/>
          <rdf:li rdf:parseType="Resource">
            <stEvt:action>saved</stEvt:action>
            <stEvt:when>2026-01-02T14:30:00+00:00</stEvt:when>
            <stEvt:softwareAgent="SyntheticEditor 1.1</stEvt:softwareAgent>
            <stEvt:changed>/metadata</stEvt:changed>
          </rdf:li>
        </rdf:Seq>
      </xmpMM:History>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""

out_path = Path("data/synthetic/sample_rich.pdf")
writer = PdfWriter()
page = writer.add_blank_page(width=612, height=792)

# Inject /Info metadata
writer.add_metadata(
    {
        "/Author": "testuser",
        "/Creator": "SyntheticAuthor 2.4",
        "/Producer": "ForensicLab-Test",
    }
)

# Inject XMP metadata stream on /Root
xmp_stream = StreamObject()
xmp_stream[NameObject("/Type")] = NameObject("/Metadata")
xmp_stream[NameObject("/Subtype")] = NameObject("/XML")
xmp_stream.set_data(XMP_PACKET)
xmp_ref = writer._add_object(xmp_stream)
writer._root_object[NameObject("/Metadata")] = xmp_ref

# Inject synthetic font resources (standard + subsetted)
font_f1 = DictionaryObject(
    {
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    }
)
font_f2 = DictionaryObject(
    {
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/TrueType"),
        NameObject("/BaseFont"): NameObject("/ABCDEF+Calibri-Bold"),
    }
)
page[NameObject("/Resources")] = DictionaryObject(
    {
        NameObject("/Font"): DictionaryObject(
            {
                NameObject("/F1"): writer._add_object(font_f1),
                NameObject("/F2"): writer._add_object(font_f2),
            }
        )
    }
)

# Inject URI annotations (standard web link + high-severity mailto link)
writer.add_annotation(
    page_number=0,
    annotation=Link(rect=(50, 700, 200, 720), url="https://example.org/forensic-test"),
)
writer.add_annotation(
    page_number=0,
    annotation=Link(rect=(50, 660, 200, 680), url="mailto:testuser@example.invalid"),
)

with out_path.open("wb") as f:
    writer.write(f)

print(f"Created {out_path}")
