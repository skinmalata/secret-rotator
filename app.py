import asyncio
import json
import logging

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pathlib import Path

from src.config import config
from src.gitlab_client import GitLabClient
from src.secret_detector import scan_repository, deduplicate_matches, confirm_with_ai, SecretMatch
from src.rotator import rotate_secret

logging.basicConfig(level=getattr(logging, config.log_level.upper(), logging.INFO))
logger = logging.getLogger(__name__)

app = FastAPI(title="Secret Rotator", version="1.0.0")
gl = GitLabClient()

templates_dir = Path(__file__).parent / "templates"
templates_dir.mkdir(exist_ok=True)
templates = Jinja2Templates(directory=str(templates_dir))

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Secret Rotator</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0d1117;color:#e6edf3;min-height:100vh}
.container{max-width:960px;margin:0 auto;padding:2rem 1rem}
h1{font-size:2rem;font-weight:700;margin-bottom:.25rem;background:linear-gradient(135deg,#58a6ff,#3fb950);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.subtitle{color:#8b949e;margin-bottom:2rem;font-size:.95rem}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.5rem;margin-bottom:1.5rem}
.card h2{font-size:1.1rem;margin-bottom:1rem;color:#f0f6fc}
label{display:block;margin-bottom:.5rem;color:#8b949e;font-size:.9rem;font-weight:500}
input,select{width:100%;padding:.6rem .8rem;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#e6edf3;font-size:.95rem;margin-bottom:1rem}
input:focus{outline:none;border-color:#58a6ff}
button{background:#238636;color:#fff;border:none;padding:.6rem 1.2rem;border-radius:6px;font-size:.95rem;font-weight:600;cursor:pointer}
button:hover{background:#2ea043}
button:disabled{opacity:.6;cursor:not-allowed}
button.danger{background:#da3633}
button.danger:hover{background:#f85149}
.spinner{display:inline-block;width:16px;height:16px;border:2px solid #30363d;border-top-color:#58a6ff;border-radius:50%;animation:spin .6s linear infinite;vertical-align:middle;margin-right:8px}
@keyframes spin{to{transform:rotate(360deg)}}
.severity-critical{color:#f85149;font-weight:600}
.severity-high{color:#d29922}
.severity-medium{color:#58a6ff}
.severity-low{color:#8b949e}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:.75rem;font-weight:600;text-transform:uppercase}
.badge-critical{background:#f85149;color:#fff}
.badge-high{background:#d29922;color:#0d1117}
.badge-medium{background:#1f6feb;color:#fff}
.badge-low{background:#30363d;color:#8b949e}
.summary{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:1rem;margin:1rem 0;white-space:pre-wrap;font-family:monospace;font-size:.85rem;line-height:1.6;max-height:400px;overflow-y:auto}
.result-item{padding:.8rem 0;border-bottom:1px solid #21262d}
.result-item:last-child{border-bottom:none}
.actions{display:flex;gap:.5rem;margin-top:.5rem}
.ml-2{margin-left:.5rem}
.hidden{display:none}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-bottom:1rem}
@media(max-width:640px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="container">
<h1>Secret Rotator</h1>
<p class="subtitle">AI agent that finds and rotates leaked secrets in GitLab repositories — powered by Gemini + GitLab MCP</p>

<div class="card">
<h2>Scan Repository</h2>
<form id="scanForm">
<div class="grid">
<div>
<label for="project">GitLab Project Path</label>
<input type="text" id="project" name="project" placeholder="my-group/my-project" required>
</div>
<div>
<label for="branch">Branch</label>
<input type="text" id="branch" name="branch" value="main">
</div>
</div>
<button type="submit" id="scanBtn">Scan for Secrets</button>
</form>
<div id="spinner" class="hidden" style="margin-top:1rem"><span class="spinner"></span> Scanning repository...</div>
<div id="results"></div>
</div>

<div id="mcpSection" class="card hidden">
<h2>GitLab MCP Actions</h2>
<p style="color:#8b949e;margin-bottom:1rem">Use GitLab MCP tools to create issues and merge requests for the findings above.</p>
<button id="createIssueBtn" disabled>Create Issue on GitLab via MCP</button>
<button id="createMrBtn" disabled>Create Fix MR via MCP</button>
<div id="mcpResult" style="margin-top:1rem"></div>
</div>
</div>

<script>
let currentMatches = [];

document.getElementById('scanForm').onsubmit = async (e) => {
e.preventDefault();
const project = document.getElementById('project').value.trim();
const branch = document.getElementById('branch').value.trim();
if (!project) return;

const btn = document.getElementById('scanBtn');
btn.disabled = true;
document.getElementById('spinner').classList.remove('hidden');
document.getElementById('results').innerHTML = '';

const eventSource = new EventSource('/api/scan/stream?project='+encodeURIComponent(project)+'&branch='+encodeURIComponent(branch));

eventSource.onmessage = (event) => {
const data = JSON.parse(event.data);
if (data.type === 'progress') {
document.getElementById('results').innerHTML = '<p style="color:#8b949e">'+data.message+'</p>';
} else if (data.type === 'result') {
eventSource.close();
btn.disabled = false;
document.getElementById('spinner').classList.add('hidden');
renderResults(data);
}
};

eventSource.onerror = () => {
eventSource.close();
btn.disabled = false;
document.getElementById('spinner').classList.add('hidden');
document.getElementById('results').innerHTML = '<p style="color:#f85149">Connection error. Try again.</p>';
};
};

function renderResults(data) {
currentMatches = data.matches || [];
const container = document.getElementById('results');

if (data.matches && data.matches.length > 0) {
let html = '<div style="margin-bottom:1rem"><strong>'+data.matches.length+' secret'+(data.matches.length>1?'s':'')+' found</strong> in '+data.files_scanned+' files</div>';
let sevCounts = {critical:0,high:0,medium:0,low:0};
data.matches.forEach(m => { sevCounts[m.severity] = (sevCounts[m.severity]||0)+1 });
html += '<div style="display:flex;gap:1rem;margin-bottom:1rem">';
for (const [sev, count] of Object.entries(sevCounts)) {
if (count > 0) html += '<span class="badge badge-'+sev+'">'+sev+' ('+count+')</span>';
}
html += '</div>';

data.matches.forEach((m, i) => {
html += '<div class="result-item">';
html += '<span class="badge badge-'+m.severity+'">'+m.severity+'</span> ';
html += '<strong>'+m.pattern+'</strong>';
html += '<div style="color:#8b949e;font-size:.85rem;margin-top:.25rem">'+m.file+':'+m.line_number+'</div>';
html += '<div style="font-family:monospace;font-size:.8rem;color:#d29922;margin-top:.25rem">'+escapeHtml(m.match_preview)+'</div>';
html += '<div style="font-size:.8rem;color:#8b949e;margin-top:.25rem">'+escapeHtml(m.rotation_hint)+'</div>';
html += '<div class="actions">';
html += '<button onclick="rotateSecret('+i+')" class="danger">Rotate via GCP SM</button>';
html += '</div>';
html += '</div>';
});
container.innerHTML = html;
document.getElementById('mcpSection').classList.remove('hidden');
document.getElementById('createIssueBtn').disabled = false;
document.getElementById('createMrBtn').disabled = false;
} else {
container.innerHTML = '<p style="color:#3fb950">No secrets found. Your repository looks clean.</p>';
}
}

async function rotateSecret(index) {
const match = currentMatches[index];
const btn = event.target;
btn.disabled = true;
btn.textContent = 'Rotating...';
try {
const resp = await fetch('/api/rotate', {
method: 'POST',
headers: {'Content-Type':'application/json'},
body: JSON.stringify({secret_text:match.match_preview,secret_type:match.pattern,file_path:match.file}),
});
const result = await resp.json();
btn.textContent = result.success ? 'Rotated ✅' : 'Failed ❌';
if (!result.success) btn.style.background = '#da3633';
} catch(e) {
btn.textContent = 'Error ❌';
}
}

function escapeHtml(s) {
const d = document.createElement('div');
d.textContent = s;
return d.innerHTML;
}
</script>
</body>
</html>
"""


@app.on_event("startup")
async def startup():
    templates_dir = Path(__file__).parent / "templates"
    templates_dir.mkdir(exist_ok=True)
    index_path = templates_dir / "index.html"
    index_path.write_text(HTML_TEMPLATE, encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
async def index():
    index_path = Path(__file__).parent / "templates" / "index.html"
    if index_path.exists():
        return HTMLResponse(index_path.read_text(encoding="utf-8"))
    return HTMLResponse(HTML_TEMPLATE)


@app.get("/api/scan/stream")
async def scan_stream(project: str, branch: str = "main"):
    from fastapi.responses import StreamingResponse
    import asyncio

    async def event_stream():
        try:
            yield f"data: {json.dumps({'type': 'progress', 'message': 'Resolving project...'})}\n\n"
            await asyncio.sleep(0.1)
            project_info = gl.resolve_project(project)
            if not project_info:
                yield f"data: {json.dumps({'type': 'result', 'matches': [], 'files_scanned': 0, 'error': f'Project {project} not found'})}\n\n"
                return
            pid = project_info["id"]

            yield f"data: {json.dumps({'type': 'progress', 'message': f'Listing files in {project}...'})}\n\n"
            await asyncio.sleep(0.1)
            files = gl.list_project_files(pid, branch)
            if not files:
                yield f"data: {json.dumps({'type': 'result', 'matches': [], 'files_scanned': 0, 'error': 'No files found'})}\n\n"
                return

            yield f"data: {json.dumps({'type': 'progress', 'message': f'Scanning {len(files)} files for secrets...'})}\n\n"
            await asyncio.sleep(0.1)

            file_contents = {}
            for f in files:
                content = gl.get_file_content(pid, f["path"], branch)
                if content:
                    file_contents[f["path"]] = content

            all_matches = scan_repository(file_contents)
            flat_matches = [m for sublist in all_matches for m in sublist]
            unique = deduplicate_matches(flat_matches)

            yield f"data: {json.dumps({'type': 'progress', 'message': f'Aggregating {len(unique)} potential matches...'})}\n\n"
            await asyncio.sleep(0.1)

            serialized = [m.to_dict() for m in unique]
            yield f"data: {json.dumps({'type': 'result', 'matches': serialized, 'files_scanned': len(files)})}\n\n"

        except Exception as e:
            logger.exception("Scan error")
            yield f"data: {json.dumps({'type': 'result', 'matches': [], 'files_scanned': 0, 'error': str(e)})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.post("/api/rotate")
async def rotate_secret_endpoint(request: Request):
    body = await request.json()
    secret_text = body.get("secret_text", "")
    secret_type = body.get("secret_type", "")
    file_path = body.get("file_path", "")
    result = rotate_secret(secret_text, secret_type, file_path)
    if result is None:
        return {"success": False, "error": "GCP project not configured"}
    return {"success": result.success, "error": result.error, "version_id": result.secret_version_id}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8080)
