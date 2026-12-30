# Seclyst

**Five security analysis tools. One console.**

Seclyst is a local platform that brings five independent security tools together
behind a single workbench. It lets an analyst triage a suspicious file, enrich an
indicator, hunt through Windows event logs, dissect a phishing email, and test
a detection rule against those events — without juggling five terminals, five browser
tabs, and five sets of results.

Each tool keeps **its own original backend and its own original interface**.
Seclyst runs them on separate ports, hosts the real interfaces inside one console,
and adds the layer that was always missing: shared navigation, live health,
aggregated recent work, job tracking, and one place for API keys.

[![CI](https://github.com/EclipseManic/SecLyst/actions/workflows/ci.yml/badge.svg)](https://github.com/EclipseManic/SecLyst/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Node](https://img.shields.io/badge/node-20.19%2B-339933?logo=node.js&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-4B5563)
![License](https://img.shields.io/badge/license-MIT-blue)

![The Seclyst command center](gallery/home.png)

---

## Why this exists

A real investigation crosses tools constantly. You pull a hash out of an alert,
look it up, find a dropped file, scan the file, read the log that shows how it
ran, trace the email that delivered it, and check whether an existing rule
would have caught the activity.

Every one of those steps usually means a different tool with its own login, its
own history, and its own copy of your notes. Seclyst removes that friction. It
does not re-implement the tools or dumb them down — it keeps them exactly as they
are and unifies the space around them, so the finding you just made in one tool
is still there when you switch to the next.

## The five tools

Each tool is the genuine article: the original backend and the original interface,
running on its own port and framed inside the console. What follows is what each
one does and why an analyst reaches for it.

### 1. IOC Lookup — *"Is this indicator known-bad?"*

Enrichment and investigation for indicators of compromise: IP addresses, domains,
file hashes, URLs, crypto wallets, phone numbers, and breached credentials.

- **What it does:** queries multiple threat-intelligence providers for a single
  indicator and returns a **consensus verdict**, with each provider's raw evidence
  kept next to the score so you can see exactly what produced it.
- **Why it matters:** one provider is often wrong or silent. Cross-checking several
  and keeping the evidence is the difference between a guess and a defensible call.
- **Also there:** a relationship graph between indicators, structured exports,
  batch enrichment, and saved investigations.

![IOC Lookup inside Seclyst](gallery/tool-ioc.png)

### 2. Malware Analyzer — *"What is this file, and what does it do?"*

Static, threat-intelligence, sandbox, and YARA analysis of a suspicious payload.
The updated analyzer is bundled in Seclyst; no sibling repository is needed.

- **What it does:** inspects executable and document structure (PE, ELF, Mach-O,
  Office, PDF, archives), runs a bundled YARA corpus, and raises capability flags.
- **Archive handling:** inspect and scan nested archive contents with bounded
  extraction. The 7-Zip command-line tool is required for archive inspection.
- **Why it matters:** it answers the first question in any incident — is this
  benign, unknown, or malicious — and gives you the indicators to keep hunting.
- **Optional cloud enrichment:** VirusTotal, Hybrid Analysis, Triage, and FileScan.
  Submitting an unknown sample to a public service is **off by default**.

![Malware Analyzer inside Seclyst](gallery/tool-malware.png)

### 3. Event Analyzer — *"What actually happened on this host?"*

Windows event-log (EVTX) ingestion, search, and threat hunting.

- **What it does:** ingests EVTX files into a local, searchable index, extracts
  indicators, and matches **Sigma rules**, tagging hits with MITRE ATT&CK
  techniques.
- **Why it matters:** the log is where an intrusion becomes visible. This turns
  thousands of raw events into the handful that matter, with the technique named.
- **Also there:** analyst notes, bookmarks, and report exports.

![Event Analyzer inside Seclyst](gallery/tool-events.png)

### 4. Phishing Mail Detector — *"Is this email a phish, and why?"*

Email authentication, routing, content, and attachment forensics.

- **What it does:** checks SPF, DKIM, DMARC, and ARC; analyses the sender and any
  lookalike domain; walks the mail hops; inspects URLs and body content for
  credential-harvesting patterns; and reads attachments with text extraction,
  QR decoding, and OCR.
- **Why it matters:** phishing is how most incidents start. This gives a verdict
  **and the reasons behind it**, so the call can be explained, not just asserted.
- **Also there:** risk scoring and MITRE ATT&CK mapping.

![Phishing Mail Detector inside Seclyst](gallery/tool-phishing.png)

### 5. RuleForge — *“Would our rule have caught it?”*

Replay recorded events against an existing rule. Start with **RuleForge → Home →
Try an example** for a two-event Windows logon test, or choose **Validate** to
import your own logs and rule.

- Review field coverage, missing data and the comparisons behind each verdict.
- Use labelled events to identify false positives and missed detections.
- Reopen a report to compare revisions against the same evidence. A separate
  outcome column lets you compare local replay with recorded SIEM results.

[Validation guide and sample files](engines/ruleforge/README.md) · [Example report](gallery/ruleforge-report.png)

![RuleForge inside Seclyst](gallery/tool-ruleforge.png)

## What the console adds

The five tools are the point. This is what makes them one product instead of five
tabs:

- **One launch.** A single command starts the console and all five tools; one
  shutdown stops everything.
- **Original interfaces, untouched.** Tool UIs are served by their own backends,
  so REST calls, server-sent events, WebSockets, uploads, and downloads behave
  exactly as they did standalone.
- **Persistent tool state.** A tool mounts on first visit and stays mounted, so
  switching tools keeps your route, form state, and live connections.
- **Durable jobs.** Long-running analysis survives navigation and restarts through
  a SQLite job queue with ordered events, leases, and recovery.
- **One place for keys.** VirusTotal lookups from three different tools share one
  broker with a global rate policy, de-duplication, caching, and a circuit breaker.
- **Loopback-only by default.** Every listener is bound to your machine and guarded
  by a per-launch access token. Active scanning, URL fetching, public submission,
  and webhooks are all opt-in.

Want the full picture — architecture, the API, storage, security model, and how to
extend it? Read **[DETAILS.md](DETAILS.md)**.

## Screenshots

Every screen image lives in **[`gallery/`](gallery/)** — real captures of a running
instance, plus the original interface of each engine, screen by screen.

## Requirements

- Python **3.11+**
- Node.js **20.19+** with npm
- A modern Chromium, Firefox, or Edge browser
- 7-Zip CLI for Malware Analyzer archive inspection
- Optional native utilities used by individual analyzers: Tesseract OCR,
  `libmagic`, `libzbar`

## Install

```bash
python scripts/setup.py
```

The setup script creates `.venv`, installs the Python engines, installs locked
Node dependencies, and builds both the console and the IOC interface.
On Windows, install 7-Zip for archive analysis with:

```powershell
.venv\Scripts\python.exe engines\malware\setup_environment.py --skip-python
```

On Linux or macOS, install the 7-Zip CLI with your system package manager.

```bash
python scripts/setup.py --dev          # add the test and browser-verification toolchain
python scripts/setup.py --skip-python  # rebuild the interfaces only
```

## Run

Windows:

```powershell
.venv\Scripts\python.exe run.py
```

Linux or macOS:

```bash
.venv/bin/python run.py
```

Seclyst opens at **http://127.0.0.1:7000/**.

| Flag | Effect |
| --- | --- |
| `--no-browser` | Start without opening a browser window |
| `--no-engines` | Serve the console only, without starting the tools |
| `--port <n>` | Change the console port from `7000` |
| `--host <h>` | Choose a loopback host (`127.0.0.1`, `localhost`, `::1`) |

Tool ports (7101–7105) are not standalone entry points while Seclyst is running.
Each launch mints a random access token, the console bootstraps private tool
sessions, and direct unauthenticated requests to those ports are rejected.

### Terminal activity

The terminal shows screen changes and analysis updates from all five engines.
Look for starts, outcomes and rejected submissions under each tool's name.
RuleForge also prints dataset saves, report IDs and refusal codes. Detailed
engine output stays in `data/logs/<engine>.log`. Health polling stays out of
the terminal.

## Configure

Copy `.env.example` to `.env`. Values are read server-side and inherited by the
tools; they are never exposed to the browser.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECLYST_MALWARE_PORT` … `SECLYST_RULEFORGE_PORT` | `7101`–`7105` | Internal tool ports |
| `SECLYST_MALWARE_REPO` | bundled engine | Optional local Malware Analyzer override |
| `SECLYST_DURABLE_JOBS` | `true` | Durable job kernel (rollback switch) |
| `SECLYST_PROVIDER_BROKER` | `true` | Shared provider broker (rollback switch) |
| `SECLYST_DATABASE_PATH` | `data/seclyst.db` | Control-plane database |
| `VT_API_KEY`, `TRIAGE_API_KEY`, `URL_SCAN_API_KEY` | empty | Threat-intelligence keys |
| `SHODAN_API_KEY`, `GREYNOISE_API_KEY`, `IPINFO_API_KEY`, `ETHERSCAN_API_KEY` | empty | Enrichment keys |
| `ENABLE_ACTIVE_PORT_SCAN` | `false` | Active network scanning |
| `ENABLE_URL_CONTENT_FETCH` | `false` | Outbound URL fetching |
| `ENABLE_PUBLIC_URL_SUBMISSION` | `false` | Public sample submission |
| `WEBHOOKS_ENABLED` | `false` | Outbound webhooks |

Secrets can live in your OS keyring instead of `.env`:

```bash
.venv/bin/python -m seclyst_backend credentials set virustotal
.venv/bin/python -m seclyst_backend credentials status
```

The **Settings** screen shows which source each key came from. Full details are in
[DETAILS.md](DETAILS.md#configuration-and-credentials).

### Per-tool settings

The same screen's **Tool configuration** section edits each engine's own settings
from the console, so you do not have to hand-edit an engine's file. Every field is
one the engine actually reads:

| Tool | Settings | Groups |
| --- | --- | --- |
| Malware Analyzer | 41 | Rate limits, timeouts, analysis, submission, polling, cache |
| IOC Lookup | 19 | Safety, concurrency, deadlines, scoring, retention |
| Event Analyzer | 8 | Viewing, limits, storage |
| Phishing Detector | 6 | Limits, network |
| RuleForge | 1 | Storage |

Malware's list is generated from `engines/malware/config.json`, so a key added
there appears on the screen without a second list to keep in step. Because that
engine reads its config at import, Seclyst writes the merged file to
`data/malware/config.json` and points the engine at it with
`SECLYST_MALWARE_CONFIG`; the tracked file in `engines/` is never edited. Every
other tool takes its settings as environment variables on the process Seclyst
starts.

Saved values are validated against the engine's own types and choices — a bad
value is rejected with the field named, not silently ignored. **Reset defaults**
clears a tool's saved values. A change applies on the next Seclyst start, which
the save response reports as `restart_required`.

## Project layout

| Path | What lives there |
| --- | --- |
| `web/` | The console UI — one React + Vite app. |
| `seclyst_backend/` | The platform backend: HTTP API, durable jobs, provider broker, artifacts, database, and schema migrations. |
| `engines/` | The five tools. Code and tests only — no UI, no docs, no manifests. |
| `tests/` | Platform test suite. Each tool keeps its own suite inside its folder. |
| `scripts/` | Setup, verification, and screenshot tooling. |
| `gallery/` | Screenshots: the console, and each tool's original interface. |
| `data/` | Local state: databases, uploads, logs. Git-ignored. |
| `DETAILS.md` | The deep-dive reference for everything above. |

## Documentation

- **[DETAILS.md](DETAILS.md)** — the deep-dive: every tool in depth, the platform
  design, the HTTP API, configuration, storage, security, operations, and how to
  add an engine.
- **[gallery/](gallery/)** — screenshots of the console and the original tools.

## License

MIT. See [`LICENSE`](LICENSE). All five tools are original work by the repository
owner.
