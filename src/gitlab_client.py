import logging

import requests

from .config import config

logger = logging.getLogger(__name__)


class GitLabClient:
    def __init__(self, url: str | None = None, token: str | None = None):
        self.base_url = (url or config.gitlab_url).rstrip("/")
        self.token = token or config.gitlab_token
        self.session = requests.Session()
        self.session.headers.update({
            "PRIVATE-TOKEN": self.token,
            "User-Agent": "SecretRotator/1.0",
        })

    def _api(self, path: str, params: dict | None = None) -> requests.Response:
        url = f"{self.base_url}/api/v4/{path.lstrip('/')}"
        resp = self.session.get(url, params=params)
        if not resp.ok:
            logger.warning(f"GitLab API {resp.status_code}: {url}")
        return resp

    def resolve_project(self, project_identifier: str) -> dict | None:
        encoded = project_identifier.replace("/", "%2F")
        resp = self._api(f"projects/{encoded}")
        if resp.ok:
            return resp.json()
        resp = self._api("projects", {"search": project_identifier})
        if resp.ok and resp.json():
            return resp.json()[0]
        return None

    def list_project_files(self, project_id: int, ref: str = "main") -> list[dict]:
        items = []
        self._walk_tree(project_id, ref, "", items)
        return items

    def _walk_tree(self, project_id: int, ref: str, path: str, items: list[dict]):
        resp = self._api(f"projects/{project_id}/repository/tree", {"ref": ref, "path": path, "per_page": 100})
        if not resp.ok:
            return
        for item in resp.json():
            if item["type"] == "tree":
                self._walk_tree(project_id, ref, item["path"], items)
            else:
                items.append(item)

    def get_file_content(self, project_id: int, file_path: str, ref: str = "main") -> str | None:
        encoded_path = file_path.replace("/", "%2F")
        resp = self._api(f"projects/{project_id}/repository/files/{encoded_path}/raw", {"ref": ref})
        if resp.ok:
            return resp.text
        return None

    def create_branch(self, project_id: int, branch_name: str, source_branch: str = "main") -> bool:
        resp = self.session.post(
            f"{self.base_url}/api/v4/projects/{project_id}/repository/branches",
            json={"branch": branch_name, "ref": source_branch},
            headers={"PRIVATE-TOKEN": self.token},
        )
        return resp.ok

    def update_file(self, project_id: int, file_path: str, content: str, branch: str, commit_message: str) -> bool:
        resp = self.session.put(
            f"{self.base_url}/api/v4/projects/{project_id}/repository/files/{file_path.replace('/', '%2F')}",
            json={
                "branch": branch,
                "content": content,
                "commit_message": commit_message,
            },
            headers={"PRIVATE-TOKEN": self.token},
        )
        return resp.ok

    def get_merge_request_diffs(self, project_id: int, mr_iid: int) -> list[dict] | None:
        resp = self._api(f"projects/{project_id}/merge_requests/{mr_iid}/diffs")
        return resp.json() if resp.ok else None
