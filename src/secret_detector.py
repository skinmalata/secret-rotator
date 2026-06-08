import re
import logging

from google import genai
from google.genai import types

from .config import config
from .patterns import SECRET_PATTERNS, SecretPattern

logger = logging.getLogger(__name__)


class SecretMatch:
    def __init__(self, pattern: SecretPattern, match: re.Match, line: str, line_number: int, file_path: str):
        self.pattern_name = pattern["name"]
        self.severity = pattern["severity"]
        self.description = pattern["description"]
        self.rotation_hint = pattern["rotation_hint"]
        self.match_text = match.group()
        self.start = match.start()
        self.end = match.end()
        self.line = line.strip()
        self.line_number = line_number
        self.file_path = file_path
        self.ai_confirmed: bool | None = None
        self.risk_reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern_name,
            "severity": self.severity,
            "description": self.description,
            "match_preview": self.match_text[:40] + ("..." if len(self.match_text) > 40 else ""),
            "line": self.line,
            "line_number": self.line_number,
            "file": self.file_path,
            "ai_confirmed": self.ai_confirmed,
            "risk_reason": self.risk_reason,
            "rotation_hint": self.rotation_hint,
        }

    def __repr__(self) -> str:
        return f"[{self.severity.upper()}] {self.pattern_name} in {self.file_path}:{self.line_number}"


def scan_file(file_path: str, content: str) -> list[SecretMatch]:
    matches: list[SecretMatch] = []
    lines = content.split("\n")
    for line_num, line in enumerate(lines, 1):
        for pattern in SECRET_PATTERNS:
            for match in re.finditer(pattern["regex"], line):
                matches.append(SecretMatch(pattern, match, line, line_num, file_path))
    return matches


def scan_repository(files: dict[str, str]) -> list[list[SecretMatch]]:
    all_results = []
    for file_path, content in files.items():
        if _should_skip(file_path):
            continue
        matches = scan_file(file_path, content)
        if matches:
            all_results.append(matches)
    return all_results


def _should_skip(file_path: str) -> bool:
    skip_dirs = [
        "node_modules", ".git", "__pycache__", ".venv", "venv",
        ".idea", ".vscode", "dist", "build", ".next", ".terraform",
    ]
    skip_extensions = [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".tar", ".gz", ".bz2",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ]
    parts = file_path.replace("\\", "/").split("/")
    for d in skip_dirs:
        if d in parts:
            return True
    for ext in skip_extensions:
        if file_path.lower().endswith(ext):
            return True
    return False


def deduplicate_matches(all_matches: list[SecretMatch]) -> list[SecretMatch]:
    seen = set()
    unique = []
    for m in all_matches:
        key = (m.file_path, m.line_number, m.match_text)
        if key not in seen:
            seen.add(key)
            unique.append(m)
    return unique


async def confirm_with_ai(raw_matches: list[SecretMatch], project_name: str) -> list[SecretMatch]:
    if not raw_matches:
        return []
    client = genai.Client()
    confirmed = []
    for match in raw_matches:
        prompt = (
            f"You are a security expert reviewing potential secret leaks.\n"
            f"Project: {project_name}\n"
            f"File: {match.file_path}\n"
            f"Line: {match.line}\n"
            f"Pattern matched: {match.pattern_name}\n"
            f"Matched text: {match.match_text[:60]}...\n\n"
            f"Is this a real leaked secret or a false positive? "
            f"Consider:\n"
            f"- Is this in a test/fake file?\n"
            f"- Is this a sample/example value?\n"
            f"- Is this a placeholder?\n"
            f"- Could this be real credential?\n\n"
            f"Answer ONLY with a JSON: {{\"is_secret\": true/false, \"reason\": \"short explanation\"}}"
        )
        try:
            response = client.models.generate_content(
                model=config.gemini_model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.1,
                    max_output_tokens=200,
                ),
            )
            text = response.text.strip()
            text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
            import json
            result = json.loads(text)
            match.ai_confirmed = result.get("is_secret", True)
            match.risk_reason = result.get("reason", "")
            if match.ai_confirmed:
                confirmed.append(match)
        except Exception as e:
            logger.warning(f"AI confirmation failed for {match.file_path}:{match.line_number}: {e}")
            match.ai_confirmed = True
            confirmed.append(match)
    return confirmed
