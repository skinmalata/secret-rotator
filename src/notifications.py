import json
import logging

import requests

logger = logging.getLogger(__name__)


def send_slack(webhook_url: str, message: str) -> bool:
    try:
        resp = requests.post(webhook_url, json={"text": message}, timeout=10)
        resp.raise_for_status()
        return True
    except Exception as e:
        logger.error(f"Slack notification failed: {e}")
        return False


def send_discord(webhook_url: str, message: str) -> bool:
    try:
        resp = requests.post(webhook_url, json={"content": message}, timeout=10)
        resp.raise_for_status()
        return True
    except Exception as e:
        logger.error(f"Discord notification failed: {e}")
        return False


SEVERITY_EMOJI = {
    "critical": "🔥",
    "high": "⚠️",
    "medium": "🔶",
    "low": "ℹ️",
}


def notify_findings(project_path: str, summary: str, findings: list[dict], channels: list[dict]):
    for ch in channels:
        notify_on = {s.strip().lower() for s in ch.get("notify_on", "critical,high").split(",")}
        relevant = [f for f in findings if f.get("severity", "").lower() in notify_on]
        if not relevant:
            continue
        by_severity: dict[str, list[dict]] = {}
        for f in relevant:
            by_severity.setdefault(f.get("severity", "low"), []).append(f)
        lines = [f"🔐 *Secret Rotator Alert* — `{project_path}`"]
        lines.append(f"_{summary}_\n")
        for sev in ("critical", "high", "medium", "low"):
            items = by_severity.get(sev)
            if items:
                emoji = SEVERITY_EMOJI.get(sev, "")
                lines.append(f"{emoji} *{sev.upper()}* ({len(items)}):")
                for f in items[:5]:
                    lines.append(f"  • `{f.get('file', '?')}:{f.get('line_number', '?')}` — {f.get('pattern', '?')}")
                if len(items) > 5:
                    lines.append(f"  … and {len(items) - 5} more")
                lines.append("")
        message = "\n".join(lines)
        if ch["channel_type"] == "slack":
            send_slack(ch["webhook_url"], message)
        elif ch["channel_type"] == "discord":
            send_discord(ch["webhook_url"], message)
        logger.info(f"Sent notification to {ch['channel_type']}")
