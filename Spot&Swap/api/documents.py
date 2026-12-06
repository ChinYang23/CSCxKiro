"""
Turn an uploaded document into plain text so detector.scan() can check it.

Supported: plain text (.txt .md .csv .tsv .json .log), Word (.docx), PDF (.pdf).
Everything happens in memory; nothing is written to disk or logged.

A Word file holds more than its main text: headers, footers, footnotes, comments,
text boxes and form fields all travel with the file. They are extracted too, so
private data hidden there is found. Things that stay inside the original file but
are not part of the text (tracked deletions, author name) are reported as notes.
"""
from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET

MAX_UPLOAD_BYTES = 10 * 1024 * 1024      # the file as uploaded
MAX_TEXT_CHARS = 50_000                  # same limit as /api/scan
MAX_DOCX_XML_BYTES = 50 * 1024 * 1024    # unpacked size of the parts we read (zip-bomb guard)
MAX_PDF_PAGES = 300

TEXT_TYPES = {".txt", ".md", ".csv", ".tsv", ".json", ".log"}
SUPPORTED = sorted(TEXT_TYPES | {".docx", ".pdf"})


class DocumentError(Exception):
    """A problem the user can act on. The message is shown to them as is."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


@dataclass
class Extracted:
    text: str
    kind: str                                    # "text" | "docx" | "pdf"
    notes: list[str] = field(default_factory=list)


def extract(filename: str, data: bytes) -> Extracted:
    if len(data) > MAX_UPLOAD_BYTES:
        raise DocumentError(f"This file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.", 413)
    ext = _extension(filename)
    if ext in TEXT_TYPES:
        result = Extracted(_decode_text(data), "text")
    elif ext == ".docx":
        result = _docx(data)
    elif ext == ".pdf":
        result = _pdf(data)
    elif ext == ".doc":
        raise DocumentError("Old Word files (.doc) can't be read. Open it in Word and save as .docx.", 415)
    else:
        raise DocumentError("This file type isn't supported. Use " + ", ".join(SUPPORTED) + ".", 415)

    if not result.text.strip():
        if result.kind == "pdf":
            raise DocumentError("No text found. This looks like a scanned PDF: Spot&Swap can't read "
                                "text inside images, so check it by eye.", 422)
        raise DocumentError("This file has no text to check.", 422)
    if len(result.text) > MAX_TEXT_CHARS:
        raise DocumentError(f"This document has {len(result.text):,} characters of text. Spot&Swap checks up to "
                            f"{MAX_TEXT_CHARS:,} at a time: split it into parts.", 413)
    return result


def _extension(filename: str) -> str:
    name = filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    return "." + name.rsplit(".", 1)[-1] if "." in name else ""


# ---------------------------------------------------------------------------
# Plain text
# ---------------------------------------------------------------------------
def _decode_text(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data:
        raise DocumentError("This doesn't look like a text file.", 415)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")      # older Windows files


# ---------------------------------------------------------------------------
# Word (.docx): a zip of XML parts, read with the standard library
# ---------------------------------------------------------------------------
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
P, TBL, TR, TC, T = W + "p", W + "tbl", W + "tr", W + "tc", W + "t"
TAB, BR, CR, DEL_TEXT, NB_HYPHEN, TXBX = (W + "tab", W + "br", W + "cr", W + "delText",
                                         W + "noBreakHyphen", W + "txbxContent")
SDT, SDT_CONTENT = W + "sdt", W + "sdtContent"
# Word stores text boxes twice: a modern copy (mc:Choice) and an old one (mc:Fallback).
MC_FALLBACK = "{http://schemas.openxmlformats.org/markup-compatibility/2006}Fallback"
DC_CREATOR = "{http://purl.org/dc/elements/1.1/}creator"
CP_LAST_BY = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy"


def _docx(data: bytes) -> Extracted:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise DocumentError("This Word file is damaged or isn't really a .docx.") from None
    names = set(z.namelist())
    if "word/document.xml" not in names:
        raise DocumentError("This Word file is damaged or isn't really a .docx.")
    unpacked = sum(i.file_size for i in z.infolist() if i.filename.startswith(("word/", "docProps/")))
    if unpacked > MAX_DOCX_XML_BYTES:
        raise DocumentError("This Word file is too large to check.", 413)

    stats = {"deleted": 0}

    def lines_of(part: str) -> list[str]:
        root = _parse_xml(z.read(part))
        return [line for line in _blocks(root, stats) if line.strip()]

    def parts(prefix: str) -> list[str]:
        return sorted(n for n in names if n.startswith("word/" + prefix) and n.endswith(".xml"))

    sections = [lines_of("word/document.xml")]
    notes = []
    extra = [
        ("Headers and footers", parts("header") + parts("footer")),
        ("Footnotes and endnotes", parts("footnotes") + parts("endnotes")),
        ("Comments", parts("comments")),
    ]
    for title, part_names in extra:
        lines = [line for p in part_names for line in lines_of(p)]
        if lines:
            sections.append([f"--- {title} ---"] + lines)
            notes.append(f"Includes {title.lower()}, which are part of the file even if you don't see them.")

    if stats["deleted"]:
        notes.append("The file has tracked changes with deleted text. It isn't shown here but is still inside "
                     "the .docx: don't upload the original file. Accept all changes first, or paste the safe copy.")
    if "docProps/core.xml" in names:
        props = _parse_xml(z.read("docProps/core.xml"))
        if any((props.findtext(tag) or "").strip() for tag in (DC_CREATOR, CP_LAST_BY)):
            notes.append("The file's properties include the author's name. Remove it before sharing the "
                         "original (Word: File > Info > Check for Issues > Inspect Document).")

    return Extracted("\n\n".join("\n".join(s) for s in sections if s), "docx", notes)


def _parse_xml(raw: bytes) -> ET.Element:
    # Word never uses DOCTYPE. Refusing it blocks entity tricks (e.g. "billion laughs").
    upper = raw.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise DocumentError("This Word file contains something unexpected and wasn't opened.")
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        raise DocumentError("This Word file is damaged or isn't really a .docx.") from None


def _blocks(el: ET.Element, stats: dict) -> list[str]:
    """Lines of text for a container (body, cell, header, comment...), in reading order."""
    lines: list[str] = []
    for child in el:
        if child.tag == P:
            text, boxes = _paragraph(child, stats)
            lines.append(text)
            for box in boxes:                                  # text boxes inside the paragraph
                lines.extend(_blocks(box, stats))
        elif child.tag == TBL:
            # One line per row, cells separated by tabs. Rows may sit inside a content control.
            for row in child.findall(TR) + child.findall(f"{SDT}/{SDT_CONTENT}/{TR}"):
                cells = [" ".join(x for x in _blocks(cell, stats) if x.strip()) for cell in row.findall(TC)]
                lines.append("\t".join(cells))
        elif child.tag == MC_FALLBACK:
            continue                                           # duplicate copy of a text box
        else:
            lines.extend(_blocks(child, stats))                # content controls, comment wrappers, etc.
    return lines


def _paragraph(p: ET.Element, stats: dict) -> tuple[str, list[ET.Element]]:
    out: list[str] = []
    boxes: list[ET.Element] = []

    def walk(el: ET.Element) -> None:
        for child in el:
            tag = child.tag
            if tag == MC_FALLBACK:
                continue
            if tag == TXBX:
                boxes.append(child)
                continue
            if tag == T:
                out.append(child.text or "")
            elif tag == TAB:
                out.append("\t")
            elif tag in (BR, CR):
                out.append("\n")
            elif tag == NB_HYPHEN:
                out.append("-")
            elif tag == DEL_TEXT:
                stats["deleted"] += 1
            walk(child)

    walk(p)
    return "".join(out), boxes


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def _pdf(data: bytes) -> Extracted:
    try:
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
    except ImportError:
        raise DocumentError("PDF support isn't installed. Run: pip install -r api/requirements.txt", 501) from None
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            raise DocumentError("This PDF is password-protected. Remove the password first.")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise DocumentError(f"This PDF has more than {MAX_PDF_PAGES} pages: split it into parts.", 413)
        pages = [(page.extract_text() or "").strip() for page in reader.pages]
        author = (reader.metadata or {}).get("/Author") if reader.metadata else None
    except DocumentError:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError, OSError):
        raise DocumentError("This PDF is damaged and couldn't be read.") from None
    notes = []
    if author and str(author).strip():
        notes.append("The PDF's properties include an author name. Remove it before sharing the original file.")
    return Extracted("\n\n".join(p for p in pages if p), "pdf", notes)
