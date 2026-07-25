# 🛡️ SurakshaAI

**Financial Safety for Rural India** — built for the Maverick Effect Challenge.

SurakshaAI helps people who are new to smartphones, live in rural areas, or are
unfamiliar with online scams check whether a message, screenshot, or phone
call they received is likely a scam — in plain, simple language.

---

## What It Does

Paste a message, upload a screenshot, or paste a call transcript. You get:
- **Risk Score** (0–100)
- **Verdict** (Safe / Suspicious / High Risk)
- **Reasons** for the verdict
- **Recommendation** on what to do next
- **Read-aloud** button for anyone who prefers listening over reading

Analysis runs through a **hybrid pipeline**:
1. An **offline rule engine** (`rules.py`) — instant, no internet needed. Covers
   OTP/PIN requests, urgency pressure, suspicious links, bank/government
   impersonation, lottery/reward bait, UPI payment requests, **fake/predatory
   loan offers** (no-CIBIL instant approval, upfront processing/unlock fees,
   unofficial loan apps), and basic Hindi/Gujarati/Hinglish scam-term detection.
2. **Gemini AI** (`analyzer.py`) — deeper contextual analysis, when available.

---

## Project Structure

```
SurakshaAI/
├── app.py              # Streamlit UI (5 tabs — see below)
├── analyzer.py          # Gemini API integration
├── rules.py              # Offline rule-based scam detector
├── ocr.py                  # Screenshot text extraction (Tesseract OCR)
├── database.py              # SQLite: scam history + community reports
├── prompts.py                 # System prompt for Gemini
├── requirements.txt
├── packages.txt                # System package for deployment (tesseract-ocr)
├── .env.example                  # Template for your API key
├── .env                            # Your actual API key (never commit this)
├── .gitignore
├── assets/                          # Images/icons
├── docs/                              # Project docs/notes
└── data/                                # SQLite database lives here at runtime
```

---

## App Tabs

| Tab | What it does |
|---|---|
| 📝 Analyze Text | Paste an SMS/WhatsApp/email message directly |
| 🖼️ Analyze Screenshot | Upload a screenshot; OCR extracts the text (editable before analysis) |
| 📞 Call Transcript | Paste what a suspicious caller said |
| 🕘 History | Every message you've analyzed on this device, with verdicts |
| 👥 Community Reports | Flag a scam message so others can search for it later |

---

## Setup

### 1. Open the project folder in your terminal

```bash
cd SurakshaAI
```

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv
source venv/bin/activate       # Windows: venv\Scripts\activate
```

### 3. Install Tesseract OCR (system package, not pip)

Screenshot analysis needs the Tesseract OCR engine installed on your machine:

- **Windows:** download the installer from the [UB-Mannheim Tesseract build](https://github.com/UB-Mannheim/tesseract/wiki), then make sure `tesseract.exe` is on your PATH.
- **Mac:** `brew install tesseract`
- **Linux (Debian/Ubuntu):** `sudo apt-get install tesseract-ocr`

If you skip this, the rest of the app still works — the Screenshot tab will just show a clear message that OCR isn't available instead of crashing.

### 4. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 5. Add your Gemini API key

Get a free API key from [Google AI Studio](https://aistudio.google.com/apikey).

Open `.env` and replace the placeholder:

```
GEMINI_API_KEY=your_actual_api_key_here
```

> The app still works without a valid key — it just skips the Gemini analysis
> and shows the offline rule-based result. Uncheck "Use Gemini AI" in the UI,
> or leave the key as the placeholder, to run fully offline.

### 6. Run the app

```bash
streamlit run app.py
```

Opens at `http://localhost:8501`.

---

## Deployment (Streamlit Community Cloud)

This project is deployment-ready:
- `requirements.txt` — Python packages
- `packages.txt` — system packages (installs `tesseract-ocr` for you automatically)

Steps:
1. Push this project to a GitHub repo (`.env` is gitignored — don't commit your real key)
2. Go to [share.streamlit.io](https://share.streamlit.io), connect your repo, set the main file to `app.py`
3. In the app's **Settings → Secrets**, add:
   ```
   GEMINI_API_KEY = "your_actual_key"
   ```
4. Deploy

**⚠️ Known limitation:** Streamlit Community Cloud's free tier uses an
*ephemeral* filesystem — the SQLite database (`data/suraksha.db`) resets on
every redeploy/restart. That's fine for a hackathon demo of History and
Community Reports, but a real production community-reporting feature (shared
persistently across all users) needs a hosted database like Postgres or
Supabase instead of local SQLite. Swapping this is a contained change — only
`database.py` would need to change, since `app.py` just calls its functions.

---

## Roadmap Status

### Phase 1 — ✅ Completed
- Streamlit UI, Gemini integration, JSON output, basic text-paste analysis

### Phase 2 — ✅ Completed
- Hybrid pipeline (rule engine + Gemini), color-coded verdicts, progress bar
- Graceful fallback if Gemini/API key/internet unavailable
- Edge-case hardening (false positives, links without `http://`, malformed AI JSON, missing packages)

### Phase 3 — ✅ Completed
- Screenshot OCR analysis (`ocr.py`, tested end-to-end with Tesseract)
- Call transcript analysis (reuses the same pipeline via a dedicated tab)
- Offline rule engine refinement (tuned weights, tested against real-style scam and legitimate messages)
- Scam history (SQLite, `database.py`)

### Phase 4 — ✅ Built, with honest caveats
- **Hindi/Gujarati/Hinglish keyword detection** — a starter set covering common
  terms (account-blocked, urgent, KYC, lottery, PIN requests). **Not yet
  validated by a native speaker against real regional scam messages** — treat
  as a first draft, worth refining with real examples before relying on it.
- **Voice output** ("Read result aloud") — works fully offline via the
  browser's built-in text-to-speech, no extra dependency.
- **Voice input** — not implemented yet. Reliable microphone capture in
  Streamlit needs an additional component package (e.g.
  `streamlit-mic-recorder` or `streamlit-webrtc`). Wiring it in is a
  contained addition to `app.py` — install the package, add a recorder
  widget, pipe its output into the existing `compute_analysis()` function.
- **Community scam reporting** — implemented and working (SQLite-backed,
  searchable). Works great as a local/demo feature. For genuine multi-user
  sharing in production, see the deployment note above about swapping to a
  hosted database.
- **Deployment** — project is deployment-ready (`packages.txt` +
  `requirements.txt` + secrets pattern documented above). Follow the
  deployment steps above to publish it live.

---

## Testing Notes

This project has been tested at the module level, not just written and assumed to work:
- Rule engine: ~20 edge cases (empty input, emoji, 5000-char messages, Hindi/Gujarati/Hinglish scam and non-scam messages, real scam phrasing vs. legitimate rent/EMI reminders)
- OCR: a synthetic screenshot generated and read back correctly end-to-end via Tesseract
- Database: every function (add/get/search/clear for both history and community reports) run against a real SQLite file
- Full pipeline: screenshot → OCR → rule analysis → history save, run together as one flow
- Gemini integration: JSON parsing tested against clean, code-fenced, and malformed responses, plus graceful degradation when the package or API key is missing

**Before presenting/demoing:** run `streamlit run app.py` and click through all 5 tabs at least once with a real Gemini API key configured, to catch anything environment-specific that unit tests wouldn't surface (browser rendering, live API round-trip, etc.).

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `GEMINI_API_KEY not found` / `not set` | Make sure `.env` has a real key, not the placeholder |
| `google-genai package is not installed` | Run `pip install -r requirements.txt` again |
| Screenshot tab says OCR not available | Install Tesseract (see Setup step 3) — it's a system package, not a pip package |
| Gemini analysis shows an error | Check internet connection and that your API key is valid |
| Port already in use | `streamlit run app.py --server.port 8502` |
| `ModuleNotFoundError: No module named 'streamlit'` | Your venv isn't activated, or dependencies aren't installed |

---

## Team / Challenge

Built for the **Maverick Effect Challenge**.
