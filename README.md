# Password Strength Analyzer with 1M Breached-Password Hash Check

A local Python/Flask cybersecurity project that analyzes password structure, risky patterns, common-password indicators, personal information reuse, and breached-password hash matches.

The app runs locally and does not store, log, or transmit the tested password.

## Features

- Password strength score from 0 to 100
- Estimated entropy and rough offline crack-time estimate
- Character set analysis
- Built-in common-password sample blocklist
- Personal-info checks against username, email, name, company, or school
- Pattern detection for sequences, repeated characters, keyboard walks, dates/years, and predictable words
- Optional 1M SHA-1 breached-password-derived blocklist check
- Flask web interface
- CLI support
- Unit tests

## 1M SHA-1 Breached-Password Blocklist

This project does not need to store plaintext RockYou passwords in the application.

The flow is:

```text
password input -> SHA-1 hash locally -> compare hash against split blocklist files
```

Expected generated files:

```text
data/rockyou_top_1m_sha1_part_01.txt
data/rockyou_top_1m_sha1_part_02.txt
data/rockyou_top_1m_sha1_part_03.txt
data/rockyou_top_1m_sha1_part_04.txt
```

## Generate the 1M Hash Files

Place your local `rockyou.txt` file here:

```text
data/rockyou.txt
```

Then run:

```bash
python tools/generate_rockyou_hashlist.py
```

This creates the 4 split SHA-1 hash files inside `data/`.

The raw `data/rockyou.txt` file is ignored by Git and should not be uploaded.

## Run Locally

```bash
python -m venv .venv
```

Windows PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run:

```bash
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## GitHub Upload

Upload the project files and the generated hash files.

Do not upload:

```text
.venv/
__pycache__/
.pytest_cache/
data/rockyou.txt
```

## CV Bullet

**Password Strength Analyzer with 1M Breached-Password Hash Check**  
Developed a local Python/Flask password security tool that evaluates password strength, detects weak patterns and personal-information reuse, and checks user input against a 1M-entry SHA-1 breached-password-derived blocklist. The tool provides clear security recommendations while avoiding password storage, logging, or transmission.
