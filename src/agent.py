import logging

from google.adk import Agent
from google.adk.tools.mcp_tool.mcp_toolset import MCPToolset, StreamableHTTPConnectionParams

from .config import config
from .gitlab_client import GitLabClient
from .secret_detector import SecretMatch, scan_file, deduplicate_matches
from .rotator import rotate_secret

logger = logging.getLogger(__name__)


def _get_mcp_tools() -> list:
    if not config.gitlab_mcp_url:
        return []
    try:
        mcp_tools = MCPToolset(
            connection_params=StreamableHTTPConnectionParams(
                url=config.gitlab_mcp_url,
                headers={"PRIVATE-TOKEN": config.gitlab_token} if config.gitlab_token else {},
            ),
        )
        return [mcp_tools]
    except Exception as e:
        logger.warning(f"Failed to connect to GitLab MCP: {e}")
        return []


def create_agent() -> Agent:
    gl = GitLabClient()

    def scan_project(project_path: str, branch: str = "main") -> str:
        project = gl.resolve_project(project_path)
        if not project:
            return f"Project '{project_path}' not found on {config.gitlab_url}"
        pid = project["id"]
        files = gl.list_project_files(pid, branch)
        if not files:
            return f"No files found in {project_path} (check branch name: {branch})"

        all_matches: list[SecretMatch] = []
        for f in files:
            content = gl.get_file_content(pid, f["path"], branch)
            if content:
                matches = scan_file(f["path"], content)
                all_matches.extend(matches)

        unique = deduplicate_matches(all_matches)
        if not unique:
            return f"No secrets detected in {project_path} ({len(files)} files scanned)."

        summary = f"Scan complete for **{project_path}** ({len(files)} files):\n\n"
        by_severity: dict[str, list[SecretMatch]] = {"critical": [], "high": [], "medium": [], "low": []}
        for m in unique:
            by_severity.setdefault(m.severity, []).append(m)
        for sev in ("critical", "high", "medium", "low"):
            if by_severity.get(sev):
                summary += f"**{sev.upper()}** ({len(by_severity[sev])}):\n"
                for m in by_severity[sev]:
                    summary += f"- {m.pattern_name} in `{m.file_path}:{m.line_number}`\n"
                summary += "\n"
        return summary

    def rotate_found_secret(secret_text: str, secret_type: str, file_path: str) -> str:
        result = rotate_secret(secret_text, secret_type, file_path)
        if result is None:
            return "Rotation failed: no GCP project configured. Set GCP_PROJECT_ID."
        if result.success:
            return (
                f"Secret rotated.\n"
                f"Stored in: `{result.secret_version_id}`\n"
                f"Replace the old value in your code with a reference to Secret Manager."
            )
        return f"Rotation failed: {result.error}"

    tools = [scan_project, rotate_found_secret]
    mcp = _get_mcp_tools()
    tools.extend(mcp)

    return Agent(
        name="secret_rotator",
        model=config.gemini_model,
        instruction=(
            "You are a security engineer bot that finds and rotates leaked secrets in GitLab repositories.\n\n"
            "Your tools:\n"
            "1. **scan_project(project_path, branch)** — Scan all files in a GitLab project for leaked secrets\n"
            "2. **rotate_found_secret(secret_text, secret_type, file_path)** — Rotate a confirmed secret via GCP Secret Manager\n"
            "3. **GitLab MCP tools** — create_issue, create_merge_request, create_workitem_note, search\n\n"
            "Workflow:\n"
            "- Call `scan_project` to scan a project (e.g., 'my-group/my-project')\n"
            "- Review findings. Critical/High need immediate action.\n"
            "- Call `rotate_found_secret` for each secret the user wants rotated.\n"
            "- After rotation, ask the user if you should create a GitLab issue to track it.\n"
            "- If yes, use GitLab MCP `create_issue` tool.\n"
            "- Offer to create an MR that removes the secret from code.\n"
            "- If yes, use GitLab MCP `create_merge_request` tool.\n\n"
            "Security rules:\n"
            "- Never show full secret values — only first 10 characters.\n"
            "- Always confirm with user before rotating or writing to GitLab.\n"
            "- Never echo secrets back verbatim in responses.\n"
        ),
        tools=tools,
    )
