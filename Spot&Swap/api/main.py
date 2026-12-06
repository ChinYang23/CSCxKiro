"""
Spot&Swap local server: the web app + the API on one localhost port.

Start:  ./start.sh  (Mac/Linux)   or   start.bat  (Windows)
        or manually:  cd api && python -m uvicorn main:app --port 8000
Open:   http://127.0.0.1:8000        (the app)
Docs:   http://127.0.0.1:8000/docs   (interactive API docs)

Privacy by design:
- Nothing is stored. Each request is processed in memory and forgotten.
- /api/redact returns the placeholder mapping to the CLIENT, which keeps it.
- /api/explain sends only data TYPES (e.g. "IC", "PHONE") to the optional LLM, never the values.
"""
from __future__ import annotations

import os
from pathlib import Path

from typing import Annotated
from urllib.parse import unquote

from fastapi import APIRouter, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

import detector
import documents

WEB_INDEX = Path(__file__).resolve().parent.parent / "web" / "index.html"

app = FastAPI(title="Spot&Swap API", version="1.1.0",
              description="Catch private data before you paste it into an AI tool.")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],          # lets a browser extension or bot call the API; tighten for production
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

api = APIRouter(prefix="/api")


# ---------- request models ----------
class TextIn(BaseModel):
    text: str = Field(..., max_length=50_000, examples=["My IC is 030415-10-1234, call me at 012-345 6789"])
    hide: list[Annotated[str, Field(max_length=detector.MAX_HIDE_TERM_CHARS)]] = Field(
        default_factory=list, max_length=detector.MAX_HIDE_TERMS,
        description="Extra text to hide that the rules missed, e.g. a nickname. Matched in any case.")


class RedactIn(TextIn):
    keep_ids: list[int] = Field(default_factory=list, description="Finding ids the user chose NOT to redact")


class RestoreIn(BaseModel):
    text: str = Field(..., max_length=50_000, description="The AI's reply containing placeholders")
    mapping: dict[str, str] = Field(..., description="Placeholder -> original value, as returned by /api/redact")


class ExplainIn(BaseModel):
    types: list[str] = Field(..., description="Finding types only, e.g. ['IC','PHONE']. Never send values.")
    language: str = Field("en", pattern="^(en|bm)$")


# ---------- API endpoints ----------
@api.get("/health")
def health():
    return {"ok": True, "app": "Spot&Swap", "version": app.version}


@api.post("/scan")
def scan(body: TextIn):
    """SPOT + UNDERSTAND: find sensitive data, score the risk, explain each item.
    Values are masked in the response so logs and screens don't leak them."""
    result = detector.scan(body.text, body.hide)
    data = result.to_dict(include_values=False)
    data["if_already_pasted"] = detector.response_plan(result)
    return data


@api.post("/extract")
async def extract(
    request: Request,
    x_filename: str = Header(..., description="File name, URL-encoded (e.g. encodeURIComponent)"),
):
    """UPLOAD: turn a document into plain text for /scan and /redact.
    Send the file's bytes as the request body. The name goes in a header, not the
    URL, so it never appears in the server's access log. Nothing is saved."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > documents.MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"This file is larger than {documents.MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    data = await request.body()
    try:
        doc = documents.extract(unquote(x_filename), data)
    except documents.DocumentError as exc:
        raise HTTPException(exc.status, str(exc)) from None
    return {"kind": doc.kind, "text": doc.text, "chars": len(doc.text), "notes": doc.notes}


@api.post("/redact")
def redact(body: RedactIn):
    """RESPOND (before sending): safe version with placeholders + the mapping the client keeps."""
    result = detector.scan(body.text, body.hide)
    safe_text, mapping = detector.redact(body.text, result, set(body.keep_ids))
    return {
        "safe_text": safe_text,
        "mapping": mapping,
        "redacted": len(mapping),
        "warnings": [f.label for f in result.findings if not f.redactable],
    }


@api.post("/restore")
def restore(body: RestoreIn):
    """RESPOND (after the AI answers): put the real values back into the reply."""
    return {"text": detector.restore(body.text, body.mapping)}


@api.post("/explain")
def explain(body: ExplainIn):
    """UNDERSTAND: friendly explanation. Uses Claude if ANTHROPIC_API_KEY is set,
    otherwise the built-in explanations. Only types are sent, never values."""
    types = [t for t in body.types if t in detector.EXPLAIN]
    fallback = {t: {"why": detector.EXPLAIN[t][0], "if_pasted": detector.EXPLAIN[t][1]} for t in types}

    key = os.getenv("ANTHROPIC_API_KEY")
    if not key or not types:
        return {"source": "built-in", "explanations": fallback}

    try:
        import anthropic  # optional: pip install anthropic
        client = anthropic.Anthropic(api_key=key)
        lang = "Bahasa Malaysia" if body.language == "bm" else "simple English"
        msg = client.messages.create(
            model=os.getenv("SPOTSWAP_MODEL", "claude-haiku-5-5"),
            max_tokens=500,
            messages=[{
                "role": "user",
                "content": (
                    f"A Malaysian student was about to paste text containing these kinds of personal data "
                    f"into an AI chatbot: {', '.join(types)}. In {lang}, in 3 short sentences, explain "
                    f"kindly what could go wrong and the single most important thing to do instead. "
                    f"No scare tactics."
                ),
            }],
        )
        return {"source": "claude", "summary": msg.content[0].text, "explanations": fallback}
    except Exception as exc:  # never fail the user because the LLM is down
        return {"source": "built-in", "explanations": fallback, "note": f"LLM unavailable: {type(exc).__name__}"}


app.include_router(api)


# ---------- the web app ----------
@app.get("/", include_in_schema=False)
def home():
    if WEB_INDEX.exists():
        return FileResponse(WEB_INDEX, headers={"Cache-Control": "no-store"})
    return HTMLResponse("<h1>web/index.html not found</h1><p>Run <code>python web/build.py</code>.</p>", 500)


if __name__ == "__main__":  # python main.py also works
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("PORT", "8000")))
