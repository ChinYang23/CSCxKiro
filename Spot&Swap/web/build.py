# Inlines engine.js into the page so index.html is one self-contained file.
from pathlib import Path
here = Path(__file__).parent
page = (here / "template.html").read_text().replace("/*ENGINE*/", (here / "engine.js").read_text(), 1)
(here / "index.html").write_text(page)
print("built index.html", len(page), "bytes")
