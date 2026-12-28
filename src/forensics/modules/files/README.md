# How to use
to run the pdf extraction and anlyzer (pdf.py) simply parse the data directly through the terminal via python -c:

`python -c "
import json
from forensics.modules.files.pdf import analyze_pdf
print(json.dumps(analyze_pdf('data/external/test.pdf').to_dict(), indent=2))
"`

