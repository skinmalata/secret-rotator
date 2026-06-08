from typing import TypedDict


class SecretPattern(TypedDict):
    name: str
    regex: str
    severity: str
    description: str
    rotation_hint: str


SECRET_PATTERNS: list[SecretPattern] = [
    {
        "name": "AWS Access Key ID",
        "regex": r"(?<![A-Z0-9])[A-Z0-9]{20}(?![A-Z0-9])",
        "severity": "high",
        "description": "AWS Access Key ID (AKIA...)",
        "rotation_hint": "Rotate in AWS IAM console",
    },
    {
        "name": "AWS Secret Access Key",
        "regex": r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])",
        "severity": "critical",
        "description": "AWS Secret Access Key",
        "rotation_hint": "Rotate in AWS IAM console and update all services using this key",
    },
    {
        "name": "Google Service Account Key",
        "regex": r"\"private_key_id\":\s*\"[A-Za-z0-9_\-]{40}\"",
        "severity": "critical",
        "description": "Google Cloud Service Account private key ID embedded in JSON",
        "rotation_hint": "Delete service account key in GCP IAM Admin, create new key",
    },
    {
        "name": "GitHub Personal Access Token",
        "regex": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}",
        "severity": "critical",
        "description": "GitHub Personal Access Token",
        "rotation_hint": "Revoke token in GitHub Settings → Developer settings → Personal access tokens",
    },
    {
        "name": "GitLab Personal Access Token",
        "regex": r"glpat-[A-Za-z0-9\-_]{20,40}",
        "severity": "critical",
        "description": "GitLab Personal Access Token",
        "rotation_hint": "Revoke token in GitLab Preferences → Access Tokens",
    },
    {
        "name": "Slack Bot Token",
        "regex": r"xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24}",
        "severity": "critical",
        "description": "Slack Bot User OAuth Token",
        "rotation_hint": "Regenerate in Slack API dashboard → OAuth & Permissions",
    },
    {
        "name": "Slack Webhook URL",
        "regex": r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+",
        "severity": "high",
        "description": "Slack Incoming Webhook URL",
        "rotation_hint": "Recreate webhook in Slack API dashboard",
    },
    {
        "name": "Discord Bot Token",
        "regex": r"[A-Za-z0-9_\-]{24}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}",
        "severity": "critical",
        "description": "Discord Bot Token",
        "rotation_hint": "Regenerate in Discord Developer Portal → Bot",
    },
    {
        "name": "Stripe Live Secret Key",
        "regex": r"sk_live_[A-Za-z0-9]{24,}",
        "severity": "critical",
        "description": "Stripe Live Secret API Key",
        "rotation_hint": "Rotate in Stripe Dashboard → API keys",
    },
    {
        "name": "Stripe Test Secret Key",
        "regex": r"sk_test_[A-Za-z0-9]{24,}",
        "severity": "low",
        "description": "Stripe Test Secret API Key (test key, low risk)",
        "rotation_hint": "Rotate in Stripe Dashboard → API keys",
    },
    {
        "name": "OpenAI API Key",
        "regex": r"sk-[A-Za-z0-9]{20,60}",
        "severity": "critical",
        "description": "OpenAI API Key",
        "rotation_hint": "Rotate in OpenAI Dashboard → API keys",
    },
    {
        "name": "Anthropic API Key",
        "regex": r"sk-ant-[A-Za-z0-9]{40,100}",
        "severity": "critical",
        "description": "Anthropic API Key",
        "rotation_hint": "Rotate in Anthropic Console → API keys",
    },
    {
        "name": "Heroku API Key",
        "regex": r"[hH][eE][rR][oO][kK][uU].*[A-Za-z0-9\-_]{20,}",
        "severity": "high",
        "description": "Heroku API Key",
        "rotation_hint": "Regenerate in Heroku Dashboard → Account → API Key",
    },
    {
        "name": "Private SSH Key",
        "regex": r"-----BEGIN\s*(?:RSA|DSA|EC|OPENSSH|PGP)\s*PRIVATE\s*KEY-----",
        "severity": "critical",
        "description": "Private cryptographic key embedded in code",
        "rotation_hint": "Generate new key pair, update public key on all servers, remove old key from authorized_keys",
    },
    {
        "name": "JWT Token",
        "regex": r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
        "severity": "high",
        "description": "JSON Web Token (likely contains session or auth claims)",
        "rotation_hint": "Issue new JWT, invalidate old token on auth server",
    },
    {
        "name": "npm Auth Token",
        "regex": r"\/\/registry\.npmjs\.org\/:_authToken=[A-Za-z0-9\-]{36}",
        "severity": "high",
        "description": "npm registry authentication token in .npmrc",
        "rotation_hint": "Regenerate token in npm Settings → Tokens",
    },
    {
        "name": "PyPI API Token",
        "regex": r"pypi-[A-Za-z0-9]{40,60}",
        "severity": "high",
        "description": "PyPI API token for package publishing",
        "rotation_hint": "Regenerate token in PyPI Account Settings → API tokens",
    },
    {
        "name": "Docker Hub Token",
        "regex": r"dckr_pat_[A-Za-z0-9_\-]{40,60}",
        "severity": "high",
        "description": "Docker Hub Personal Access Token",
        "rotation_hint": "Regenerate in Docker Hub → Account Settings → Security → Personal Access Tokens",
    },
    {
        "name": "Generic Password in Config",
        "regex": r"(?:password|passwd|pwd|secret)\s*[=:]\s*['\"][A-Za-z0-9!@#$%^&*()_+\-={}\[\]|\\:;\"'<>,.?/~`]{8,}['\"]",
        "severity": "medium",
        "description": "Potential hardcoded password or secret in configuration",
        "rotation_hint": "Move to secrets manager, replace with environment variable reference",
    },
    {
        "name": "Connection String",
        "regex": r"(?:mongodb|postgresql|mysql|redis)://[A-Za-z0-9_\-%]+:[^@\s]+@",
        "severity": "critical",
        "description": "Database connection string with embedded credentials",
        "rotation_hint": "Rotate database password, update connection string in secrets manager",
    },
]
