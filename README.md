# Secret Rotator

AI agent that finds and automatically rotates leaked secrets in GitLab repositories.

Built for the **Google Cloud Rapid Agent Hackathon** — GitLab Track.

**Tech stack:** Gemini 2.5 Pro, Google Cloud Agent Builder (ADK), GitLab MCP Server, GCP Secret Manager, Cloud Run

## How It Works

1. **Scan** — Point the agent at any GitLab project. It clones the repo structure, reads every file, and runs 20+ secret detection patterns (AWS keys, GitHub tokens, database credentials, etc.).
2. **Detect** — Regex patterns flag potential secrets. Gemini 2.5 Pro confirms real secrets vs. false positives by analyzing context (test files, example data, placeholder values).
3. **Rotate** — Confirmed secrets are rotated via GCP Secret Manager. New values are generated with cryptographic randomness.
4. **Act** — Using the GitLab MCP server, the agent creates issues, posts findings, and generates merge requests to remove leaked secrets from the codebase.

## Quick Start

### Prerequisites

- Python 3.12+
- Google Cloud project with billing enabled
- GitLab.com account (or self-managed GitLab instance)
- GitLab Ultimate trial (30-day free, covers MCP server access)

### Setup

```bash
# 1. Clone and install
git clone <your-repo-url>
cd secret-rotator
pip install -r requirements.txt

# 2. Configure environment
cp .env.example .env
# Edit .env with your GCP project ID, GitLab token, etc.

# 3. Run locally
python -m src serve
```

Open http://localhost:8080 in your browser.

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GCP_PROJECT_ID` | Yes | GCP project for Secret Manager |
| `GITLAB_TOKEN` | Yes | GitLab PAT with `read_api`, `write_repository`, `create_merge_request` |
| `GITLAB_URL` | No | GitLab instance URL (default: https://gitlab.com) |
| `GITLAB_MCP_URL` | No | MCP server URL (default: https://gitlab.com/api/v4/mcp) |
| `GEMINI_MODEL` | No | Gemini model (default: gemini-2.5-pro) |
| `SERVICE_URL` | No | Public URL of deployed service |

## Secret Detection Patterns

The agent detects 20+ secret types:

- **Cloud:** AWS Access Keys, GCP Service Account Keys, Heroku API Keys
- **Tokens:** GitHub PAT, GitLab PAT, Slack Bot Tokens, Discord Bot Tokens, npm/PyPI tokens
- **API Keys:** OpenAI, Anthropic, Stripe (live & test)
- **Credentials:** Database connection strings, hardcoded passwords, JWT tokens
- **Crypto:** Private SSH keys, PGP keys

## Deployment

```bash
# Deploy to Cloud Run
./deploy.sh
```

Or deploy manually:

```bash
gcloud run deploy secret-rotator \
  --source . \
  --region=us-central1 \
  --allow-unauthenticated \
  --set-env-vars="GCP_PROJECT_ID=$PROJECT_ID,GEMINI_MODEL=gemini-2.5-pro,GITLAB_URL=https://gitlab.com" \
  --set-secrets="GITLAB_TOKEN=gitlab-token:latest"
```

## GitLab MCP Integration

The agent integrates GitLab's MCP server to:

- `create_issue` — Create tracking issues for discovered secrets
- `create_merge_request` — Generate fix MRs that remove leaked secrets
- `create_workitem_note` — Comment on issues with rotation status

## Project Structure

```
secret-rotator/
├── src/
│   ├── __init__.py
│   ├── __main__.py       # CLI entry point
│   ├── agent.py          # ADK agent definition
│   ├── config.py         # Configuration
│   ├── gitlab_client.py  # GitLab REST API client
│   ├── mcp_tools.py      # MCP tool connection
│   ├── patterns.py       # Secret regex patterns
│   ├── rotator.py        # GCP Secret Manager rotation
│   └── secret_detector.py # Detection engine
├── app.py                # FastAPI web server
├── Dockerfile            # Container image
├── deploy.sh             # Deployment script
├── requirements.txt
└── README.md
```
