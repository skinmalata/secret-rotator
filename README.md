# Secret Rotator

> **AI agent that finds and rotates leaked secrets in GitLab repositories.**
> Powered by Gemini + GCP Secret Manager + GitLab MCP.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Features

- 🔍 **Automated Secret Scanning** — Scans all files in any GitLab repository against 20+ secret patterns (AWS keys, GCP service accounts, GitHub tokens, Stripe keys, OpenAI keys, database URLs, JWT tokens, and more)
- 🤖 **AI Confirmation** — Uses Gemini to distinguish real secrets from false positives
- 🔄 **One-Click Rotation** — Rotates detected secrets via GCP Secret Manager with auto-generated secure values
- 📊 **Dashboard** — Persistent scan history with severity breakdowns and trend tracking
- 🔔 **Notifications** — Sends alerts to Slack / Discord when secrets are found
- 🔗 **GitLab Webhook Integration** — Auto-scan on every push
- 🐳 **Docker / Cloud Run Ready** — Deploy anywhere with a single command

---

## Quick Start

### Option 1: Cloud Run (Recommended)

```bash
gcloud config set project YOUR_PROJECT_ID
gcloud run deploy secret-rotator --source . --region=us-central1 --allow-unauthenticated
```

Then set your GitLab token via the Settings page at `/settings`.

### Option 2: Docker Compose

```bash
cp .env.example .env
# Edit .env with your GitLab token and GCP project ID
docker compose up -d
```

Open http://localhost:8080

### Option 3: Local Development

```bash
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your credentials
uvicorn app:app --port 8080
```

---

## Usage

### 1. Configure

Go to **Settings** → enter your GitLab Personal Access Token and GCP Project ID.

| Setting | Description |
|---------|-------------|
| `GITLAB_TOKEN` | GitLab PAT with `read_api`, `write_repository`, `api` scopes |
| `GCP_PROJECT_ID` | Google Cloud project where secrets will be rotated |

### 2. Scan

Enter a GitLab project path (e.g., `my-group/my-project`) and click **Scan for Secrets**.

Results are grouped by severity:
- 🔥 **Critical** — Keys that grant access to production systems
- ⚠️ **High** — Credentials with significant impact
- 🔶 **Medium** — Passwords and configuration secrets
- ℹ️ **Low** — Test keys and low-risk tokens

### 3. Rotate

Click **Rotate via GCP SM** on any finding. The secret is immediately rotated in GCP Secret Manager with a cryptographically secure random value.

### 4. Automate

Set up a **GitLab Webhook** (Settings → Webhooks) to auto-scan on every push. Notifications are sent to Slack/Discord when new secrets are detected.

---

## Architecture

```
┌──────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  GitLab Repo │────▶│  Secret Rotator  │────▶│ GCP Secret Mgr  │
│              │     │  (FastAPI + ADK) │     │                 │
│  Push Event  │     │                  │     │  Rotate secrets │
│  Webhook     │     │  Gemini AI       │     │  Store new vals │
└──────────────┘     │  confirms finds  │     └─────────────────┘
                     └──────────────────┘
                             │
                     ┌───────┴────────┐
                     │                │
               ┌──────────┐   ┌──────────┐
               │ Dashboard│   │ Slack/   │
               │ History  │   │ Discord  │
               │ SQLite   │   │ Alerts   │
               └──────────┘   └──────────┘
```

### Tech Stack

| Component | Technology |
|-----------|------------|
| Web Framework | FastAPI + Uvicorn |
| AI Agent | Google ADK + Gemini 2.5 Pro |
| Secret Detection | Regex patterns + Gemini confirmation |
| Secret Rotation | GCP Secret Manager |
| GitLab Integration | GitLab REST API + GitLab MCP |
| Persistence | SQLite (WAL mode) |
| Notifications | Slack / Discord webhooks |
| Deployment | Docker, Cloud Run |

---

## API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Scan page (web UI) |
| `/dashboard` | GET | Scan history dashboard |
| `/settings` | GET | Configuration page |
| `/webhooks` | GET | Webhook setup guide |
| `/api/scan/stream` | GET | SSE stream for scanning |
| `/api/rotate` | POST | Rotate a secret |
| `/api/settings` | PUT | Save configuration |
| `/api/notifications` | POST | Add notification channel |
| `/api/webhook/gitlab` | POST | GitLab webhook receiver |
| `/api/stats` | GET | Dashboard statistics |

---

## Secret Patterns Detected

| Category | Patterns |
|----------|----------|
| **Cloud** | AWS Access Key, AWS Secret Key, GCP Service Account |
| **Code Hosting** | GitHub PAT, GitLab PAT |
| **Messaging** | Slack Bot Token, Slack Webhook, Discord Bot Token |
| **Payments** | Stripe Live Key, Stripe Test Key |
| **AI APIs** | OpenAI Key, Anthropic Key |
| **Databases** | PostgreSQL, MongoDB, MySQL, Redis connection strings |
| **Auth** | JWT Tokens, SSH Private Keys |
| **Registries** | npm token, PyPI token, Docker Hub token |
| **Other** | Heroku API Key, hardcoded passwords |

---

## Deployment

### Cloud Run (GCP)

```bash
gcloud auth login
gcloud config set project YOUR_PROJECT_ID
gcloud services enable cloudrun.googleapis.com secretmanager.googleapis.com
gcloud run deploy secret-rotator --source . --region=us-central1 --allow-unauthenticated
```

### Docker

```bash
docker build -t secret-rotator .
docker run -p 8080:8080 \
  -e GITLAB_TOKEN=glpat-... \
  -e GCP_PROJECT_ID=your-project \
  secret-rotator
```

---

## Development

```bash
# Install
pip install -r requirements.txt

# Run
uvicorn app:app --port 8080 --reload

# Test scanning via CLI
python -m src scan --project my-group/my-project
```

---

## Security

- Secrets are **never displayed in full** — only first 40 characters are shown
- Token encryption is supported via `ENCRYPTION_KEY` environment variable
- All scanning happens server-side — secrets are not exposed to the client
- Rotation generates cryptographically secure random values via `secrets` module
- Webhook events are processed asynchronously

---

## License

MIT — see [LICENSE](LICENSE)

---

## Hackathon

Built for the [Rapid Agent Hackathon](https://rapid-agent.devpost.com/) (GitLab Track).
