# TruthLens — AI-powered digital safety MVP

TruthLens helps people inspect suspicious messages and URLs, understand the warning signs, and choose safer next steps. This is a hackathon-ready full-stack starter with a responsive React frontend, FastAPI backend, optional Gemini review, Gnani voice input/output, browser OCR for screenshots, and local scan history.

## Features

- Responsive dashboard, message scanner, URL inspector, screenshot scanner, and scan history.
- Explainable deterministic checks for urgency, sensitive-data requests, payment pressure, unexpected rewards, authority claims, and URL structure.
- Optional Gemini-powered reviewer via a server-side API key. Without a key, the API remains functional using deterministic checks.
- Optional Google Safe Browsing URL reputation lookup for URLs found in message or URL scans; only URLs are sent to that service, not the full message.
- Screenshot text extraction using Tesseract.js in the browser; extracted text is analysed by the backend.
- Gnani voice assistant: browser microphone recording → WAV conversion → Prisma v3 speech-to-text → TruthLens analysis → Timbre v3 text-to-speech.
- Local browser scan history.
- Safety-focused wording: a score is an indicator, not a probability or proof of fraud.

## Requirements

- Node.js 18+
- Python 3.10+

## Setup

### 1. Install frontend dependencies

```bash
npm install
```

### 2. Set up the backend

```bash
python -m venv .venv
# Windows PowerShell:
.venv\\Scripts\\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
pip install -r backend/requirements.txt
```

Copy `.env.example` to `.env` and set `GNANI_API_KEY` to your private Gnani key. The default voice settings use Prisma v3.0, Timbre v3.0 and the multilingual Shivani voice. You can optionally set `GEMINI_API_KEY` and/or `GOOGLE_SAFE_BROWSING_API_KEY`. Google Safe Browsing is intended for non-commercial use; commercial deployments should review Google Web Risk instead. Restart the backend after changing `.env`. Do not put API keys in frontend code, paste them into chats, or commit them to source control.

### 3. Run both services

Terminal 1:

```bash
npm run api
```

Terminal 2:

```bash
npm run dev
```

Open the Vite URL, normally `http://localhost:5173`.

## API

- `GET /api/health` — service and AI configuration status.
- `POST /api/analyze` — body: `{"kind":"message","content":"..."}` or `{"kind":"url","content":"https://..."}`.
- `POST /api/voice/transcribe` — multipart WAV upload; uses Gnani Prisma v3.0 with automatic language detection.
- `POST /api/voice/speak` — JSON text and language code; returns WAV audio from Gnani Timbre v3.0.

The backend runs input parsing and deterministic signal extraction first. If `GEMINI_API_KEY` is configured, a Gemini reviewer provides a second-pass assessment. If Gemini is unavailable, deterministic output is returned.

## Tests

```bash
pip install -r backend/requirements.txt
pip install pytest
python -m pytest -q
```

## Important limitations

- The current checks are a prototype, not a certified fraud detector. A low-concern result does not mean a message or site is safe.
- URL inspection does not visit websites, inspect page content, or verify domain ownership. If configured, Google Safe Browsing checks extracted URLs against its threat lists; a no-match result is not a guarantee of safety.
- Gemini output can be wrong and should not be treated as a final verdict.
- Screenshot OCR currently uses English (`eng`). Other OCR languages can be added.
- Voice mode requires microphone permission and a valid Gnani API key with both Speech-to-Text and Text-to-Speech access. Browser recordings are limited to 25 seconds and converted to WAV before upload. This is a request/response voice workflow, not a continuous real-time conversational agent.
- Authentication, cloud database, production rate limits, monitoring, and deployment hardening are not included.

## Gnani voice integration

The integration uses the current Gnani Model APIs: Prisma v3.0 at `https://api.vachana.ai/stt/v3` for transcription and Timbre v3.0 at `https://api.vachana.ai/api/v1/tts/inference` for spoken responses. Both requests authenticate server-side with the `X-API-Key-ID` header. The browser never receives the API key.

The Voice assistant page records up to 25 seconds, converts the browser recording to PCM WAV, sends it to the backend for automatic language detection, lets the user review/edit the transcript, analyses it with TruthLens, and requests a spoken explanation. The response language can be selected as English or Malayalam. Check the Gnani dashboard to ensure the key has both STT and TTS scopes and that the selected models/voice are available to your account.

Official references: [Gnani STT quickstart](https://docs.gnani.ai/api/STT/quickstart) and [Gnani TTS quickstart](https://docs.gnani.ai/api/TTS/quickstart).

## Live URL reputation

Set `GOOGLE_SAFE_BROWSING_API_KEY` in `.env` to enable Google Safe Browsing v5 `urls.search` lookups. The integration checks at most 10 extracted URLs per scan and never submits the surrounding message text. The service is for non-commercial use; review the official terms before any public or commercial deployment. A match is a strong warning, while no match does not establish that a URL is safe.


## Hackathon demo mode

The Message scanner includes two safe, fictional sample messages: a suspicious bank-alert example and a routine announcement. They use no real brands, domains, accounts, or personal data. Use these to demonstrate both a high-concern result and a low-concern result.
