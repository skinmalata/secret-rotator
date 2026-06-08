import json
import logging
import secrets
import string
from datetime import datetime, timedelta, timezone

from google.cloud import secretmanager
from google.cloud.secretmanager_v1.types import SecretPayload, SecretVersion

from .config import config

logger = logging.getLogger(__name__)


class RotationResult:
    def __init__(self, original_secret_name: str, new_secret_value: str, secret_version_id: str, success: bool,
                 error: str | None = None):
        self.original_secret_name = original_secret_name
        self.new_secret_value = new_secret_value
        self.secret_version_id = secret_version_id
        self.success = success
        self.error = error

    def to_dict(self) -> dict:
        return {
            "original_secret_name": self.original_secret_name,
            "new_secret_value_preview": self.new_secret_value[:10] + "..." if len(self.new_secret_value) > 10 else self.new_secret_value,
            "secret_version_id": self.secret_version_id,
            "success": self.success,
            "error": self.error,
        }


def generate_new_secret(secret_type: str) -> str:
    if secret_type in ("AWS Access Key ID",):
        return "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    elif "Key" in secret_type or "Token" in secret_type:
        return "rotated_" + secrets.token_hex(32)
    elif "Password" in secret_type or "Secret" in secret_type:
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        return "".join(secrets.choice(alphabet) for _ in range(40))
    else:
        return secrets.token_hex(32)


def ensure_secret_exists(client: secretmanager.SecretManagerServiceClient, parent: str, secret_id: str) -> str:
    secret_path = f"{parent}/secrets/{secret_id}"
    try:
        client.get_secret(name=secret_path)
        return secret_path
    except Exception:
        new_secret = client.create_secret(
            parent=parent,
            secret_id=secret_id,
            secret={
                "replication": {"automatic": {}},
                "labels": {"rotated_by": "secret-rotator-agent", "created": datetime.now(timezone.utc).strftime("%Y-%m-%d")},
            },
        )
        return new_secret.name


def rotate_secret(secret_match_text: str, secret_type: str, file_path: str, project_id: str | None = None) -> RotationResult | None:
    pid = project_id or config.gcp_project_id
    if not pid:
        logger.error("No GCP project ID configured. Set GCP_PROJECT_ID.")
        return None
    parent = f"projects/{pid}"
    client = secretmanager.SecretManagerServiceClient()
    safe_name = f"rotated-{secret_type.lower().replace(' ', '-').replace('/', '-')}-{secrets.token_hex(4)}"
    try:
        secret_path = ensure_secret_exists(client, parent, safe_name)
        new_value = generate_new_secret(secret_type)
        payload = SecretPayload(data=new_value.encode("utf-8"))
        version: SecretVersion = client.add_secret_version(parent=secret_path, payload=payload)
        logger.info(f"Rotated secret {secret_type} from {file_path} → {version.name}")
        return RotationResult(
            original_secret_name=secret_type,
            new_secret_value=new_value,
            secret_version_id=version.name,
            success=True,
        )
    except Exception as e:
        logger.error(f"Rotation failed for {secret_type}: {e}")
        return RotationResult(
            original_secret_name=secret_type,
            new_secret_value="",
            secret_version_id="",
            success=False,
            error=str(e),
        )
