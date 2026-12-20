# Tamper-Evident Digital Evidence Vault

A stateless, zero-database digital evidence vault built with Python Flask and a single HTML file.

## Architecture

- **No Database / No Local Disk Storage:** All evidence generation, hashing, and verification happen in memory.
- **Portable Cryptographic Receipts:** Every evidence file is paired with a downloadable `.manifest.json` containing a hash-chained audit history (`prev_hash`) signed with server-side `HMAC-SHA256` using `VAULT_SECRET`.

## Project Structure

- `app.py` — Flask backend with `/api/generate`, `/api/transfer`, and `/api/verify` endpoints.
- `templates/index.html` — Single-page UI using Tailwind CSS CDN and vanilla `fetch()` JavaScript.
- `requirements.txt` — Python dependencies (`flask`, `gunicorn`).

## Features

1. **Generate Evidence (`/api/generate`)**
   - Generates synthetic `Network Access Log` (JSON), `Financial Transaction Record` (CSV), or `Device Telemetry` (JSON) in memory.
   - Computes `SHA-256`, signs a `CREATED` genesis block, and downloads both the evidence file and `<filename>.manifest.json`.
2. **Track Custody Transfers (`/api/transfer`)**
   - Validates the uploaded file's `SHA-256` and the manifest's `HMAC-SHA256` chain.
   - Appends a signed `TRANSFER` block linked to the previous signature and downloads the updated manifest.
3. **Verify Integrity (`/api/verify`)**
   - Recomputes `SHA-256` in memory, validates every `prev_hash` link and `HMAC-SHA256` signature, and displays a `VERIFIED` or `TAMPERED` banner with a chain-of-custody timeline.

## Local Setup

```bash
pip install -r requirements.txt
python app.py
```
