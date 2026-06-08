import argparse
import logging
import sys

from .config import config
from .agent import create_agent

logging.basicConfig(
    level=getattr(logging, config.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def main():
    parser = argparse.ArgumentParser(description="Secret Rotator Agent")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "scan", "mcp-info"])
    parser.add_argument("--project", help="GitLab project path (e.g., my-group/my-project)")
    parser.add_argument("--branch", default="main", help="Branch to scan")
    args = parser.parse_args()

    if args.command == "scan":
        if not args.project:
            print("Error: --project is required for scan command")
            sys.exit(1)
        from .agent import create_agent
        from .config import config
        print(f"Scanning {config.gitlab_url}/{args.project} (branch: {args.branch})...")
        agent = create_agent()
        result = agent.tools[0](args.project, args.branch)
        print(result)

    elif args.command == "mcp-info":
        print("GitLab MCP Server URL:", config.gitlab_mcp_url)
        print("GitLab Instance:", config.gitlab_url)
        print("GCP Project:", config.gcp_project_id or "Not set")

    else:
        import uvicorn
        print("Starting Secret Rotator web interface...")
        uvicorn.run("app:app", host="0.0.0.0", port=8080, reload=True)


if __name__ == "__main__":
    main()
