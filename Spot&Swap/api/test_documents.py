"""Uploads: documents must be turned into text without losing any private data.

Run: pytest -q
Test files are built in memory here, so no binary fixtures are kept in the repo.
All personal data is made up.
"""
import io
import zipfile
from urllib.parse import quote
from xml.sax.saxutils import escape

import pytest
from fastapi.testclient import TestClient

import detector
import documents
from main import app

client = TestClient(app)


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------
W_NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
MC_NS = 'xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"'


def para(*runs: str) -> str:
    """A Word paragraph. Each argument becomes its own run, as Word often splits text."""
    return "<w:p>" + "".join(f'<w:r><w:t xml:space="preserve">{escape(r)}</w:t></w:r>' for r in runs) + "</w:p>"


def table(*rows: list[str]) -> str:
    return "<w:tbl>" + "".join(
        "<w:tr>" + "".join(f"<w:tc>{para(c)}</w:tc>" for c in row) + "</w:tr>" for row in rows
    ) + "</w:tbl>"


def make_docx(body: str, parts: dict[str, str] | None = None, author: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr("word/document.xml", f"<w:document {W_NS} {MC_NS}><w:body>{body}</w:body></w:document>")
        for name, xml in (parts or {}).items():
            z.writestr(name, xml)
        if author:
            z.writestr("docProps/core.xml",
                       '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/'
                       'metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">'
                       f"<dc:creator>{escape(author)}</dc:creator></cp:coreProperties>")
    return buf.getvalue()


def make_pdf(lines: list[str], author: str | None = None) -> bytes:
    """A minimal valid one-page PDF with real text."""
    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = "BT /F1 11 Tf 50 750 Td 14 TL " + " ".join(f"({esc(line)}) Tj T*" for line in lines) + " ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    if author:
        objs.append(f"<< /Author ({esc(author)}) >>")
    out, offsets = b"%PDF-1.4\n", []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n{obj}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    info = f" /Info {len(objs)} 0 R" if author else ""
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R{info} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return out


def upload(filename: str, data: bytes):
    return client.post("/api/extract", content=data,
                       headers={"X-Filename": quote(filename), "Content-Type": "application/octet-stream"})


def pairs_of(text):
    return {(f.type, f.value) for f in detector.scan(text).findings}


# ---------------------------------------------------------------------------
# Word: private data in every part of the file must reach the scanner
# ---------------------------------------------------------------------------
HIDDEN_PLACES_DOCX = make_docx(
    body=(
        para("Scholarship application")
        + para("Name: ", "Nur Aisyah", " binti Ahmad")                    # one name over three runs
        + para("IC 030415-", "10-", "1234")                               # one IC over three runs
        + table(["Guardian", "IC", "Card"], ["Ali bin Abu", "850101-14-5678", "4111 1111 1111 1111"])
        # A text box: Word stores it twice, the old copy in mc:Fallback.
        + "<w:p><w:r><mc:AlternateContent><mc:Choice Requires=\"wps\"><w:drawing><w:txbxContent>"
        + para("password: Aisyah@2003")
        + "</w:txbxContent></w:drawing></mc:Choice><mc:Fallback><w:pict><w:txbxContent>"
        + para("password: Aisyah@2003")
        + "</w:txbxContent></w:pict></mc:Fallback></mc:AlternateContent></w:r></w:p>"
        # A form field (content control).
        + "<w:sdt><w:sdtContent>" + para("Matric No: A21EC0456") + "</w:sdtContent></w:sdt>"
    ),
    parts={
        "word/header1.xml": f"<w:hdr {W_NS}>{para('Tel: 012-345 6789')}</w:hdr>",
        "word/footer1.xml": f"<w:ftr {W_NS}>{para('CONFIDENTIAL')}</w:ftr>",
        "word/footnotes.xml": f"<w:footnotes {W_NS}><w:footnote w:id=\"1\">"
                              f"{para('Passport A12345678')}</w:footnote></w:footnotes>",
        "word/comments.xml": f"<w:comments {W_NS}><w:comment w:id=\"0\">"
                             f"{para('send to aisyah.ahmad@gmail.com')}</w:comment></w:comments>",
    },
    author="Nur Aisyah",
)
HIDDEN_PLACES_EXPECTED = {
    ("NAME", "Nur Aisyah binti Ahmad"),
    ("IC", "030415-10-1234"),
    ("IC", "850101-14-5678"),
    ("CARD", "4111 1111 1111 1111"),
    ("PASSWORD", "Aisyah@2003"),
    ("STUDENT_ID", "A21EC0456"),
    ("PHONE", "012-345 6789"),
    ("CONFIDENTIAL", "CONFIDENTIAL"),
    ("PASSPORT", "A12345678"),
    ("EMAIL", "aisyah.ahmad@gmail.com"),
}


def test_docx_private_data_anywhere_in_the_file_is_found():
    doc = documents.extract("form.docx", HIDDEN_PLACES_DOCX)
    assert doc.kind == "docx"
    found = pairs_of(doc.text)
    assert found - HIDDEN_PLACES_EXPECTED == set(), "unexpected findings"
    assert HIDDEN_PLACES_EXPECTED - found == set(), "missed findings"


def test_docx_text_box_is_not_duplicated():
    text = documents.extract("form.docx", HIDDEN_PLACES_DOCX).text
    assert text.count("Aisyah@2003") == 1


def test_docx_table_rows_keep_cells_apart():
    text = documents.extract("t.docx", make_docx(table(["Ali bin Abu", "850101-14-5678"]))).text
    assert "Ali bin Abu\t850101-14-5678" in text


def test_docx_tabs_breaks_and_hyphens():
    body = ('<w:p><w:r><w:t>Tel</w:t><w:tab/><w:t>012</w:t><w:noBreakHyphen/><w:t>345 6789</w:t>'
            '<w:br/><w:t>next line</w:t></w:r></w:p>')
    text = documents.extract("x.docx", make_docx(body)).text
    assert text == "Tel\t012-345 6789\nnext line"
    assert ("PHONE", "012-345 6789") in pairs_of(text)


def test_docx_notes_tell_the_user_what_else_is_in_the_file():
    notes = " ".join(documents.extract("form.docx", HIDDEN_PLACES_DOCX).notes)
    for part in ["headers and footers", "footnotes", "comments", "author"]:
        assert part in notes.lower()


def test_docx_tracked_deletions_are_reported_not_shown():
    body = para("Please update my details.") + (
        '<w:p><w:del w:id="1" w:author="x"><w:r><w:delText>IC 030415-10-1234</w:delText></w:r></w:del></w:p>')
    doc = documents.extract("x.docx", make_docx(body))
    assert "030415-10-1234" not in doc.text
    assert any("tracked changes" in n for n in doc.notes)


def test_docx_without_extras_has_no_notes():
    assert documents.extract("x.docx", make_docx(para("Hello there"))).notes == []


@pytest.mark.parametrize("xml", [
    '<!DOCTYPE w:document [<!ENTITY a "aaaa">]><w:document ' + W_NS + '><w:body/></w:document>',
    '<?xml version="1.0"?><!doctype x><x/>',
])
def test_docx_with_entities_is_refused(xml):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", xml)
    with pytest.raises(documents.DocumentError):
        documents.extract("x.docx", buf.getvalue())


def test_docx_that_unpacks_too_large_is_refused(monkeypatch):
    monkeypatch.setattr(documents, "MAX_DOCX_XML_BYTES", 10_000)
    data = make_docx(para("x" * 20_000))            # compresses small, unpacks big
    assert len(data) < 10_000
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("x.docx", data)
    assert e.value.status == 413


@pytest.mark.parametrize("data", [b"not a zip at all", make_docx("")[:50]])
def test_damaged_docx_gives_a_clear_error(data):
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("x.docx", data)
    assert "damaged" in str(e.value)


def test_zip_without_word_document_is_refused():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("hello.txt", "hi")
    with pytest.raises(documents.DocumentError):
        documents.extract("x.docx", buf.getvalue())


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def test_pdf_text_is_extracted_and_scanned():
    data = make_pdf(["Name: Nur Aisyah binti Ahmad", "IC 030415-10-1234", "Tel: 012-345 6789"])
    doc = documents.extract("form.pdf", data)
    assert doc.kind == "pdf"
    found = pairs_of(doc.text)
    for pair in [("NAME", "Nur Aisyah binti Ahmad"), ("IC", "030415-10-1234"), ("PHONE", "012-345 6789")]:
        assert pair in found, (pair, doc.text)


def test_pdf_author_is_reported():
    doc = documents.extract("f.pdf", make_pdf(["hello there"], author="Nur Aisyah"))
    assert any("author" in n for n in doc.notes)
    assert documents.extract("f.pdf", make_pdf(["hello there"])).notes == []


def test_scanned_pdf_says_it_cant_be_read():
    pypdf = pytest.importorskip("pypdf")
    w = pypdf.PdfWriter()
    w.add_blank_page(612, 792)
    buf = io.BytesIO()
    w.write(buf)
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("scan.pdf", buf.getvalue())
    assert e.value.status == 422 and "scanned" in str(e.value)


def test_password_protected_pdf_is_refused():
    pypdf = pytest.importorskip("pypdf")
    w = pypdf.PdfWriter(clone_from=io.BytesIO(make_pdf(["IC 030415-10-1234"])))
    w.encrypt(user_password="secret", algorithm="RC4-128")
    buf = io.BytesIO()
    w.write(buf)
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("locked.pdf", buf.getvalue())
    assert "password" in str(e.value)


def test_damaged_pdf_gives_a_clear_error():
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("x.pdf", b"%PDF-1.4\nthis is not really a pdf")
    assert "damaged" in str(e.value)


# ---------------------------------------------------------------------------
# Plain text files
# ---------------------------------------------------------------------------
SAMPLE_LINE = "Nama: Ali bin Abu\r\nIC 850101-14-5678, kafe\u0301"


@pytest.mark.parametrize("encoded", [
    SAMPLE_LINE.encode("utf-8"),
    b"\xef\xbb\xbf" + SAMPLE_LINE.encode("utf-8"),
    SAMPLE_LINE.encode("utf-16"),                   # Notepad's "Unicode"
], ids=["utf8", "utf8-bom", "utf16"])
def test_text_file_encodings(encoded):
    doc = documents.extract("notes.txt", encoded)
    assert doc.text == SAMPLE_LINE
    assert ("IC", "850101-14-5678") in pairs_of(doc.text)


def test_old_windows_text_file():
    doc = documents.extract("old.txt", "Caf\u00e9 IC 850101-14-5678".encode("cp1252"))
    assert doc.text == "Caf\u00e9 IC 850101-14-5678"


@pytest.mark.parametrize("name", ["data.csv", "data.TSV", "notes.md", "export.json", "server.log"])
def test_other_text_types(name):
    assert "850101-14-5678" in documents.extract(name, b"IC,850101-14-5678").text


def test_binary_file_named_txt_is_refused():
    with pytest.raises(documents.DocumentError):
        documents.extract("photo.txt", b"\x89PNG\r\n\x1a\n\x00\x00\x00")


# ---------------------------------------------------------------------------
# Limits and unsupported files
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name, status", [("old.doc", 415), ("run.exe", 415), ("noextension", 415)])
def test_unsupported_types(name, status):
    with pytest.raises(documents.DocumentError) as e:
        documents.extract(name, b"whatever")
    assert e.value.status == status


def test_empty_file_is_refused():
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("empty.txt", b"   \n")
    assert e.value.status == 422


def test_text_over_the_scan_limit_is_refused_not_cut():
    # Cutting would leave the end of the document unchecked, so refuse instead.
    with pytest.raises(documents.DocumentError) as e:
        documents.extract("big.txt", b"a" * (documents.MAX_TEXT_CHARS + 1))
    assert e.value.status == 413 and "split" in str(e.value)
    assert documents.extract("ok.txt", b"a" * documents.MAX_TEXT_CHARS).text


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def test_api_upload_then_redact_leaves_nothing():
    r = upload("Borang Aisyah.docx", HIDDEN_PLACES_DOCX)
    assert r.status_code == 200
    body = r.json()
    assert body["kind"] == "docx" and body["chars"] == len(body["text"]) and body["notes"]
    safe = client.post("/api/redact", json={"text": body["text"]}).json()["safe_text"]
    for kind, value in HIDDEN_PLACES_EXPECTED:
        if kind != "CONFIDENTIAL":
            assert value not in safe, f"{kind} survived upload + redact"


def test_api_upload_pdf_and_text():
    assert "030415-10-1234" in upload("f.pdf", make_pdf(["IC 030415-10-1234"])).json()["text"]
    assert upload("n.txt", b"IC 030415-10-1234").json()["kind"] == "text"


def test_api_filename_with_non_ascii_characters():
    assert upload("Laporan \u00e9t\u00e9 \u62a5\u544a.txt", b"hello there").status_code == 200


def test_api_errors_are_readable():
    r = upload("old.doc", b"x")
    assert r.status_code == 415 and ".docx" in r.json()["detail"]
    r = upload("big.txt", b"a" * (documents.MAX_TEXT_CHARS + 1))
    assert r.status_code == 413


def test_api_refuses_files_over_the_size_limit():
    r = upload("huge.txt", b"a" * (documents.MAX_UPLOAD_BYTES + 1))
    assert r.status_code == 413


def test_api_needs_a_filename():
    assert client.post("/api/extract", content=b"hello").status_code == 422
