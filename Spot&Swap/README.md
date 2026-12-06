# Spot&Swap: AI Privacy Guard

**Catch private data before you paste it into an AI chatbot.**
Students and workers paste IC numbers, phone numbers, bank details, passwords, health info and company documents into AI tools without thinking. Spot&Swap spots it, explains the risk, swaps it for placeholders, and puts the real details back into the AI's answer, all on the user's device.

## Getting started

**1. Install the prerequisites**

- **Python 3.9 or newer** from [python.org/downloads](https://www.python.org/downloads/). On Windows, tick *Add python.exe to PATH* in the installer.
- **Git**, if you want to clone the repo (or just download the ZIP from GitHub and unzip it).
- Internet for the first run only, to install 4 small packages. After that the app works offline.

**2. Get the code**

```bash
git clone https://github.com/ChinYang23/CSCxKiro.git
cd CSCxKiro/Spot\&Swap      # the folder name contains "&", so quote it: cd "CSCxKiro/Spot&Swap"
```

**3. Start the app**

| Your computer | Command |
|---|---|
| **Windows** | Double-click `start.bat` (or run it from a terminal) |
| **Mac / Linux** | `chmod +x start.sh` once, then `./start.sh` |
| **Docker** | `docker build -t spot-and-swap .` then `docker run -p 8000:8000 spot-and-swap` |

The first run creates a private `.venv` and installs the packages from `api/requirements.txt`, which takes about a minute. Your browser then opens the app.

**4. Check that it works**

1. Open **http://127.0.0.1:8000**. The header should show a green dot and *Connected to local server*.
2. Click **Load example**. About 12 items should light up (IC, card, password, TAC, address, API key and more).
3. Click **Copy safe text** to get the redacted version with placeholders like `[IC_1]`.
4. Optional: open **http://127.0.0.1:8000/docs** to try the API in the browser.

**5. Stop the app**

Press **Ctrl+C** in the terminal, or close the window that `start.bat` opened.

**6. Run the tests (optional)**

```bash
pip install -r api/requirements-dev.txt
cd api
pytest -q
```

### Troubleshooting

| Problem | Fix |
|---|---|
| `start.bat` says *Python 3.9 or newer is needed* | Install Python and tick *Add python.exe to PATH*, then open a new terminal and run it again. |
| *Setup failed. Check your internet connection* even though you are online | A `.venv` folder copied from another computer is broken. Delete the `.venv` folder and run `start.bat` again so it rebuilds. |
| *Port 8000 is in use* | Mac/Linux: `PORT=8080 ./start.sh`. Windows: change `set "PORT=8000"` in `start.bat`. |
| Header shows *In-browser engine* instead of *Connected to local server* | The Python server is not running. Start it with step 3, or keep using the built-in browser engine, which applies the same rules. |
| No Python at all | Open `web/index.html` directly in a browser. It has the same rules, but Word and PDF files need the local server. |

Never commit your `.venv` folder. It is specific to one computer and should stay out of git.

## The workflow

```
 ┌─────────┐   ┌──────────┐   ┌────────────┐   ┌──────────┐   ┌──────────┐   ┌───────────┐
 │ 1 PASTE │──▶│ 2 SPOT   │──▶│ 3 UNDER-   │──▶│ 4 REDACT │──▶│ 5 ASK AI │──▶│ 6 RESTORE │
 │ prompt  │   │ 14 rules │   │   STAND    │   │ [IC_1]…  │   │ safe copy│   │ real data │
 └─────────┘   └──────────┘   └────────────┘   └──────────┘   └──────────┘   └───────────┘
                    │                                                              ▲
                    │          mapping {[IC_1]: "030415-10-1234"} kept on device ───┘
                    ▼
            ┌───────────────────────┐
            │ RESPOND: already       │  delete chat, turn off training,
            │ pasted the original?   │  change password, block card, revoke key…
            └───────────────────────┘
```

| Stage | What happens | Where in code |
|---|---|---|
| **Spot** | Pattern rules find 14 kinds of sensitive data, Malaysian formats first | `detector.scan()` / `TD.scan()` |
| **Understand** | Each finding gets a severity (critical / high / medium) and a plain-language "what could go wrong" | `EXPLAIN` table, `/explain` (optional Claude) |
| **Redact** | Values become placeholders; the same value always gets the same placeholder; user can keep items visible | `redact()` |
| **Restore** | Placeholders in the AI's reply are swapped back with the originals | `restore()` |
| **Respond** | If the original was already pasted, a step list ordered by urgency | `response_plan()` / `TD.plan()` |

### What it detects

| Type | Severity | How |
|---|---|---|
| MyKad (IC) number | critical | `YYMMDD-PB-####`, month/day validated |
| Bank card | critical | 13–19 digits + Luhn check |
| Bank account | critical | number after "account / akaun / a/c" |
| Password / PIN | critical | value after "password: / kata laluan:" |
| OTP / TAC | critical | 4–8 digits near "OTP / TAC" |
| Passport | critical | A/H/K + 8 digits (Malaysian format) |
| API key | critical | OpenAI, Anthropic, AWS, GitHub, Google, Slack formats |
| Phone | high | Malaysian mobile and landline, with or without +60 |
| Email | high | standard email |
| Home address | high | Jalan/Taman/Lorong… up to postcode + state |
| Health info | high | conditions and medical terms in English and BM |
| Full name | medium | after "my name is / nama saya" incl. bin/binti/a/l/a/p |
| Student / matric no. | medium | after "matric / no. matrik / student id" |
| Confidential material | medium (warning only) | "confidential / sulit / internal only / NDA" |

## Project layout

```
spot-and-swap/
├── start.bat           ← Windows: double-click to run
├── start.sh            ← Mac / Linux: ./start.sh
├── Dockerfile          ← optional
├── web/
│   ├── index.html      ← the demo app (single file, open in any browser)
│   ├── template.html   ← page source
│   ├── engine.js       ← detection engine for the browser
│   └── build.py        ← inlines engine.js into index.html
└── api/
    ├── detector.py     ← detection engine (pure Python, no dependencies)
    ├── documents.py    ← turns uploaded .docx / .pdf / text files into text
    ├── main.py         ← FastAPI server: the app at / and the API at /api/*
    ├── test_detector.py
    ├── test_documents.py
    ├── requirements.txt      ← fastapi, uvicorn, pydantic, pypdf
    └── requirements-dev.txt  ← + pytest, httpx, anthropic (optional)
```

## Run it on localhost

You need **Python 3.9 or newer** ([python.org/downloads](https://www.python.org/downloads/); on Windows tick *Add python.exe to PATH*). The first run needs internet once to install 4 small packages; after that it works offline.

| Your computer | Do this |
|---|---|
| **Windows** | Unzip, then double-click **`start.bat`** |
| **Mac / Linux** | Unzip, open Terminal in the folder, run **`./start.sh`** |
| **Docker** | `docker build -t spot-and-swap .` then `docker run -p 8000:8000 spot-and-swap` |

Your browser opens **http://127.0.0.1:8000** automatically. The header shows a green dot and *Connected to local server* when the app is using the Python API. Interactive API docs are at **http://127.0.0.1:8000/docs**. Press **Ctrl+C** (or close the window) to stop.

Port 8000 busy? Mac/Linux: `PORT=8080 ./start.sh`. Windows: edit `set "PORT=8000"` in `start.bat`.

**Manual start** (any OS):
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Mac/Linux: source .venv/bin/activate
pip install -r api/requirements.txt
cd api
python -m uvicorn main:app --port 8000
```

**Without Python:** open `web/index.html` directly. It uses the built-in browser engine (same rules), so the demo still works if the laptop has no Python. Plain text files open there too; Word and PDF files need the local server.

**Hiding what the rules missed:** select text in your prompt and click *Hide selected text*. It becomes `[HIDDEN_1]` everywhere it appears (any case), shows up in the checklist as *Hidden by you*, and can be unticked like any other item. *Hide all* / *Show all* above the checklist tick or untick everything at once. The API takes the same list as `hide` (up to 50 pieces of text, 200 characters each).

**Opening documents:** click *Open file* or drop a file on the editor. Supported: .txt, .md, .csv, .tsv, .json, .log, .docx and .pdf, up to 10 MB and 50,000 characters of text. Word headers, footers, footnotes, comments, text boxes and form fields are checked too. Tracked deletions and the author name are reported, since they stay inside the original file. Scanned PDFs (images only) can't be read. The file is processed in memory and never saved.

**Tests:** `pip install -r api/requirements-dev.txt` then `cd api && pytest -q`. `test_browser_engine_matches_python` also needs Node.js and is skipped without it.

**AI explanations (optional):** set `ANTHROPIC_API_KEY` before starting, and `/api/explain` writes friendly explanations with Claude. Only data types are sent, never values.

**Editing the app:** change `web/template.html` or `web/engine.js`, then run `python web/build.py` and refresh the browser.

### API reference

| Endpoint | Body | Returns |
|---|---|---|
| `GET /api/health` | | `{"ok": true}` |
| `POST /api/scan` | `{"text": "...", "hide": ["Pak Mat"]}` | findings (values masked), score, verdict, `if_already_pasted` steps |
| `POST /api/extract` | the file's bytes; header `X-Filename` (URL-encoded) | `text`, `kind`, `chars`, `notes` about hidden parts of the file |
| `POST /api/redact` | `{"text": "...", "hide": ["Pak Mat"], "keep_ids": [1]}` | `safe_text`, `mapping`, warnings |
| `POST /api/restore` | `{"text": "AI reply", "mapping": {...}}` | restored text |
| `POST /api/explain` | `{"types": ["IC","PHONE"], "language": "en"\|"bm"}` | explanations (Claude if key set) |

```bash
curl -X POST http://127.0.0.1:8000/api/redact -H "Content-Type: application/json" \
  -d '{"text":"My IC is 030415-10-1234, call 012-345 6789"}'
```

## Privacy by design (say this to the judges)

1. **Nothing is stored, nothing leaves the laptop.** The server runs on 127.0.0.1 and keeps nothing between requests.
2. **The mapping stays with the user.** `/api/redact` hands the placeholder mapping back to the client.
3. **The LLM never sees the data.** `/api/explain` sends only types like `"IC"`, never the values.
4. **`/api/scan` masks values** in its response, so logs and screens don't leak them.

## 2-minute demo script

1. **Hook (15s):** "Who here has pasted something personal into ChatGPT? Your IC, your bank details, your boss's report?"
2. **Paste (20s):** Click *Load example*. 12 items light up: IC, card, password, TAC, address, asthma, an API key.
3. **Understand (20s):** Point at the IC row: "Your IC plus a selfie is how mule accounts get opened in your name."
4. **Redact (20s):** Show the safe copy with `[IC_1]`, `[CARD_1]`. Untick "Full name" to show the user stays in control. Click *Copy safe text*.
5. **Restore (20s):** Show the AI's reply with placeholders, then the restored version with real details back.
6. **Respond (15s):** "Already pasted it?" The steps are tailored: block card, change password, revoke key.
7. **Close (10s):** "Spot&Swap: spot it, swap it, then ask. Same engine as an API for extensions, bots and campus portals."

## Ideas for next steps

- **Browser extension** that runs `engine.js` on ChatGPT / Claude / Gemini text boxes and warns before *Send*.
- **Telegram bot** that redacts text for you.
- **BM interface** toggle (the rules already understand BM keywords).

Limitations: pattern rules catch common formats, not everything (e.g. names without "my name is"). A next step could add a small on-device NER model.
