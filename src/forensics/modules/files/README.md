# How to Use

To run the PDF extraction and analyzer (`pdf.py`), simply parse the data directly through the terminal via `python -c`:

```bash
python -c "
import json
from forensics.modules.files.pdf import analyze_pdf
print(json.dumps(analyze_pdf('data/external/test.pdf').to_dict(), indent=2))
"
```

## To dump the test result file:

```bash
python -c "
import json
from forensics.modules.files.pdf import analyze_pdf
print(json.dumps(analyze_pdf('data/external/test.pdf').to_dict(), indent=2))
" > data/external/test_report.json
```

## To do both:

```bash
python -c "
import json
from forensics.modules.files.pdf import analyze_pdf
print(json.dumps(analyze_pdf('data/external/test.pdf').to_dict(), indent=2))
" | tee data/external/test_report.json
```

## upgrade 
new revisions should account for embedded thumbnails, redaction/text-under-rectangle checks, further advancing the current PDF extractor capabilities.