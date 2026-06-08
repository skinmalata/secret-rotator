import asyncio
import json
import logging
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from src.config import config
from src.database import (
    init_db, get_setting, set_setting,
    save_scan, get_scans, get_scan, get_findings, mark_rotated, get_stats,
    get_notification_channels, save_notification_channel, delete_notification_channel,
)
from src.gitlab_client import GitLabClient
from src.secret_detector import scan_repository, deduplicate_matches, SecretMatch
from src.rotator import rotate_secret
from src.notifications import notify_findings

logging.basicConfig(level=getattr(logging, config.log_level.upper(), logging.INFO))
logger = logging.getLogger(__name__)

init_db()

app = FastAPI(title="Secret Rotator", version="2.0.0")
gl = GitLabClient()


ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY", "")


def mask_token(token: str) -> str:
    if len(token) <= 8:
        return token[:2] + "***"
    return token[:4] + "*" * 16 + token[-4:]


BASE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Secret Rotator</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0d1117;color:#e6edf3;min-height:100vh}
.container{max-width:1100px;margin:0 auto;padding:1rem}
.nav{display:flex;gap:1.5rem;align-items:center;padding:.75rem 0;border-bottom:1px solid #30363d;margin-bottom:2rem}
.nav a{color:#8b949e;text-decoration:none;font-size:.9rem;font-weight:500;padding:.25rem 0}
.nav a:hover,.nav a.active{color:#f0f6fc;border-bottom:2px solid #58a6ff}
.nav .brand{font-size:1.1rem;font-weight:700;background:linear-gradient(135deg,#58a6ff,#3fb950);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-right:auto}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.5rem;margin-bottom:1.5rem}
.card h2{font-size:1.1rem;margin-bottom:1rem;color:#f0f6fc}
.card h3{font-size:1rem;margin-bottom:.75rem;color:#f0f6fc}
label{display:block;margin-bottom:.5rem;color:#8b949e;font-size:.9rem;font-weight:500}
input,select,textarea{width:100%;padding:.6rem .8rem;background:#0d1117;border:1px solid #30363d;border-radius:6px;color:#e6edf3;font-size:.95rem;margin-bottom:1rem}
input:focus,select:focus{outline:none;border-color:#58a6ff}
textarea{font-family:monospace;font-size:.85rem}
button{background:#238636;color:#fff;border:none;padding:.6rem 1.2rem;border-radius:6px;font-size:.9rem;font-weight:600;cursor:pointer}
button:hover{background:#2ea043}
button:disabled{opacity:.6;cursor:not-allowed}
button.danger{background:#da3633}
button.danger:hover{background:#f85149}
button.secondary{background:#21262d;color:#e6edf3;border:1px solid #30363d}
button.secondary:hover{background:#30363d}
.spinner{display:inline-block;width:16px;height:16px;border:2px solid #30363d;border-top-color:#58a6ff;border-radius:50%;animation:spin .6s linear infinite;vertical-align:middle;margin-right:8px}
@keyframes spin{to{transform:rotate(360deg)}}
.badge{display:inline-block;padding:2px 8px;border-radius:12px;font-size:.75rem;font-weight:600;text-transform:uppercase}
.badge-critical{background:#f85149;color:#fff}
.badge-high{background:#d29922;color:#0d1117}
.badge-medium{background:#1f6feb;color:#fff}
.badge-low{background:#30363d;color:#8b949e}
.badge-rotated{background:#3fb950;color:#0d1117}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-bottom:1rem}
.grid-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:1rem;margin-bottom:1rem}
.stat-card{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:1rem;text-align:center}
.stat-card .value{font-size:1.8rem;font-weight:700;color:#f0f6fc}
.stat-card .label{font-size:.8rem;color:#8b949e;margin-top:.25rem}
.stat-card .value.critical{color:#f85149}
.stat-card .value.warning{color:#d29922}
.stat-card .value.good{color:#3fb950}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th{text-align:left;color:#8b949e;font-weight:600;padding:.6rem .8rem;border-bottom:1px solid #30363d}
td{padding:.6rem .8rem;border-bottom:1px solid #21262d}
tr:hover{background:#161b22}
.actions{display:flex;gap:.5rem;margin-top:.5rem;flex-wrap:wrap}
.result-item{padding:.8rem 0;border-bottom:1px solid #21262d}
.result-item:last-child{border-bottom:none}
.secret-preview{font-family:monospace;font-size:.8rem;color:#d29922;margin-top:.25rem;word-break:break-all}
.file-ref{color:#58a6ff;font-size:.85rem}
.hidden{display:none}
.success-msg{color:#3fb950;font-size:.9rem}
.error-msg{color:#f85149;font-size:.9rem}
.empty-state{text-align:center;padding:3rem 1rem;color:#8b949e}
.empty-state p{margin-bottom:1rem}
.code-block{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:1rem;font-family:monospace;font-size:.85rem;line-height:1.5;overflow-x:auto;margin-bottom:1rem}
.toast{position:fixed;bottom:1rem;right:1rem;padding:.75rem 1.25rem;border-radius:6px;color:#fff;font-size:.9rem;z-index:100;animation:fadeIn .2s}
.toast.success{background:#238636}
.toast.error{background:#da3633}
@keyframes fadeIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
@media(max-width:640px){.grid,.grid-3{grid-template-columns:1fr}.nav{gap:.75rem;flex-wrap:wrap}}
</style>
</head>
<body>
<div class="container">
<nav class="nav">
<a class="brand" href="/">Secret Rotator</a>
<a href="/" class="__NAV_HOME__">Scan</a>
<a href="/dashboard" class="__NAV_DASH__">Dashboard</a>
<a href="/settings" class="__NAV_SETTINGS__">Settings</a>
<a href="/webhooks" class="__NAV_WEBHOOK__">Webhooks</a>
</nav>
"""

BASE_FOOTER = """
</div>
</body>
</html>"""


def page(content: str, active: str = "home") -> str:
    nav_map = {"home": "__NAV_HOME__", "dashboard": "__NAV_DASH__", "settings": "__NAV_SETTINGS__", "webhooks": "__NAV_WEBHOOK__"}
    html = BASE_HTML
    for key, placeholder in nav_map.items():
        html = html.replace(placeholder, "active" if key == active else "")
    return html + content + BASE_FOOTER


# ── Routes ──────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    init_db()


@app.get("/", response_class=HTMLResponse)
async def index():
    return page("""
<div class="card">
<h2>🔍 Scan Repository</h2>
<p style="color:#8b949e;margin-bottom:1rem;font-size:.9rem">Enter any GitLab project path to scan for leaked secrets.</p>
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
<h2>🤖 GitLab MCP Actions</h2>
<p style="color:#8b949e;margin-bottom:1rem">Use GitLab MCP tools to create issues and merge requests for findings.</p>
<button id="createIssueBtn" disabled class="secondary">Create Issue on GitLab via MCP</button>
<button id="createMrBtn" disabled class="secondary">Create Fix MR via MCP</button>
<div id="mcpResult" style="margin-top:1rem"></div>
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
renderResults(data, project, branch);
}
};
eventSource.onerror = () => {
eventSource.close();
btn.disabled = false;
document.getElementById('spinner').classList.add('hidden');
document.getElementById('results').innerHTML = '<p style="color:#f85149">Connection error. Try again.</p>';
};
};
function renderResults(data, project, branch) {
currentMatches = data.matches || [];
const container = document.getElementById('results');
if (data.matches && data.matches.length > 0) {
let html = '<div style="margin-bottom:1rem"><strong>'+data.matches.length+' secret'+(data.matches.length>1?'s':'')+' found</strong> in '+data.files_scanned+' files</div>';
let sevCounts = {critical:0,high:0,medium:0,low:0};
data.matches.forEach(m => { sevCounts[m.severity] = (sevCounts[m.severity]||0)+1 });
html += '<div style="display:flex;gap:.5rem;margin-bottom:1rem;flex-wrap:wrap">';
for (const [sev, count] of Object.entries(sevCounts)) {
if (count > 0) html += '<span class="badge badge-'+sev+'">'+sev+' ('+count+')</span>';
}
html += '</div>';
data.matches.forEach((m, i) => {
html += '<div class="result-item">';
html += '<span class="badge badge-'+m.severity+'">'+m.severity+'</span> ';
html += '<strong style="margin-left:.25rem">'+escapeHtml(m.pattern)+'</strong>';
html += '<div class="file-ref">'+escapeHtml(m.file)+':'+m.line_number+'</div>';
html += '<div class="secret-preview">'+escapeHtml(m.match_preview)+'</div>';
html += '<div style="font-size:.8rem;color:#8b949e;margin-top:.25rem">'+escapeHtml(m.rotation_hint)+'</div>';
html += '<div class="actions">';
html += '<button onclick="rotateSecret('+i+')" class="danger">Rotate via GCP SM</button>';
html += '</div></div>';
});
container.innerHTML = html;
document.getElementById('mcpSection').classList.remove('hidden');
document.getElementById('createIssueBtn').disabled = false;
document.getElementById('createMrBtn').disabled = false;
} else {
container.innerHTML = '<p style="color:#3fb950">✓ No secrets found. Your repository looks clean.</p>';
}
}
async function rotateSecret(index) {
const match = currentMatches[index];
const btn = event.target;
btn.disabled = true;
btn.textContent = 'Rotating...';
try {
const resp = await fetch('/api/rotate', {
method:'POST', headers:{'Content-Type':'application/json'},
body: JSON.stringify({secret_text:match.match_preview, secret_type:match.pattern, file_path:match.file}),
});
const result = await resp.json();
btn.textContent = result.success ? 'Rotated ✅' : 'Failed ❌';
if(result.success) btn.className='';
else btn.style.background='#da3633';
showToast(result.success ? 'Secret rotated in GCP Secret Manager' : 'Rotation failed: '+(result.error||'unknown'), result.success);
} catch(e) {
btn.textContent = 'Error ❌';
showToast('Request failed', false);
}
}
function showToast(msg, success) {
const t = document.createElement('div');
t.className = 'toast '+(success?'success':'error');
t.textContent = msg;
document.body.appendChild(t);
setTimeout(() => t.remove(), 4000);
}
function escapeHtml(s) {
const d = document.createElement('div');
d.textContent = s;
return d.innerHTML;
}
</script>
""")


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    stats = get_stats()
    scans = get_scans(limit=20)
    rows = ""
    for s in scans:
        rows += f"""<tr><td><a href="/scan/{s['id']}" style="color:#58a6ff">{s['project_path']}</a></td>
<td>{s['branch']}</td>
<td>{s['total_findings']}</td>
<td>{s['files_scanned']}</td>
<td>{s['created_at'][:19].replace('T', ' ')}</td></tr>"""
    if not rows:
        rows = '<tr><td colspan="5" style="text-align:center;color:#8b949e;padding:2rem">No scans yet. <a href="/" style="color:#58a6ff">Run your first scan →</a></td></tr>'

    sev_bars = ""
    sev_order = ["critical", "high", "medium", "low"]
    sev_colors = {"critical": "#f85149", "high": "#d29922", "medium": "#1f6feb", "low": "#30363d"}
    for sev in sev_order:
        count = stats["by_severity"].get(sev, 0)
        pct = (count / max(stats["total_findings"], 1)) * 100
        sev_bars += f'<div style="margin-bottom:.5rem"><div style="display:flex;justify-content:space-between;font-size:.85rem;margin-bottom:.2rem"><span>{sev.title()}</span><span>{count}</span></div><div style="height:6px;background:#21262d;border-radius:3px"><div style="height:6px;width:{pct}%;background:{sev_colors[sev]};border-radius:3px"></div></div></div>'

    return page(f"""
<div class="grid-3">
<div class="stat-card"><div class="value">{stats['total_scans']}</div><div class="label">Scans Run</div></div>
<div class="stat-card"><div class="value {'critical' if stats['total_findings'] > 0 else 'good'}">{stats['total_findings']}</div><div class="label">Secrets Found</div></div>
<div class="stat-card"><div class="value good">{stats['rotated_count']}</div><div class="label">Rotated</div></div>
</div>

<div class="grid">
<div class="card">
<h2>📊 Findings by Severity</h2>
{sev_bars if stats['total_findings'] > 0 else '<div style="color:#8b949e;text-align:center;padding:2rem">No findings yet</div>'}
</div>
<div class="card">
<h2>📈 Recent Activity</h2>
<table><thead><tr><th>Project</th><th>Branch</th><th>Findings</th><th>Files</th><th>Date</th></tr></thead><tbody>{rows}</tbody></table>
</div>
</div>
""", active="dashboard")


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail(scan_id: int):
    scan = get_scan(scan_id)
    if not scan:
        return page('<div class="card"><h2>Scan not found</h2><p style="color:#8b949e">This scan does not exist.</p></div>')
    findings = get_findings(scan_id)
    items = ""
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "low")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
        rotated_badge = ' <span class="badge badge-rotated">rotated</span>' if f.get("rotated") else ''
        rotated_disabled = 'disabled' if f.get("rotated") else ''
        rotated_text = 'Rotated ✅' if f.get("rotated") else 'Rotate via GCP SM'
        items += f"""<div class="result-item" id="finding-{f['id']}">
<span class="badge badge-{sev}">{sev}</span>{rotated_badge}
<strong style="margin-left:.25rem">{f.get('pattern', '?')}</strong>
<div class="file-ref">{f.get('file_path', '?')}:{f.get('line_number', '?')}</div>
<div class="secret-preview">{f.get('match_preview', '')}</div>
<div style="font-size:.8rem;color:#8b949e;margin-top:.25rem">{f.get('rotation_hint', '')}</div>
<div class="actions">
<button onclick="rotateFinding({f['id']})" class="danger" {rotated_disabled}>{rotated_text}</button>
</div>
</div>"""
    if not items:
        items = '<div class="empty-state"><p>No findings in this scan.</p></div>'

    tags = "".join(f'<span class="badge badge-{s}">{s} ({c})</span> ' for s, c in sev_counts.items() if c > 0)

    import json
    findings_json = json.dumps([{
        "id": f["id"],
        "pattern": f.get("pattern", ""),
        "match_preview": f.get("match_preview", ""),
        "file_path": f.get("file_path", ""),
    } for f in findings])

    return page(f"""
<div class="card">
<h2>\U0001f50d Scan Results: {scan['project_path']}</h2>
<div style="color:#8b949e;font-size:.9rem;margin-bottom:1rem">
Branch: <strong>{scan['branch']}</strong> \u00b7 Files scanned: <strong>{scan['files_scanned']}</strong> \u00b7
Total findings: <strong>{scan['total_findings']}</strong> \u00b7
Date: {scan['created_at'][:19].replace('T', ' ')}
</div>
{tags}
<div style="margin-top:1rem">{items}</div>
<a href="/dashboard" style="display:inline-block;margin-top:1rem;color:#8b949e">\u2190 Back to Dashboard</a>
</div>

<script>
const FINDINGS = {findings_json};

async function rotateFinding(id) {{
    const f = FINDINGS.find(x => x.id === id);
    if (!f) return;
    const btn = document.querySelector(`#finding-${{id}} .danger`);
    btn.disabled = true;
    btn.textContent = 'Rotating...';
    try {{
        const resp = await fetch('/api/rotate', {{
            method:'POST', headers:{{'Content-Type':'application/json'}},
            body: JSON.stringify({{
                secret_text: f.match_preview,
                secret_type: f.pattern,
                file_path: f.file_path,
            }}),
        }});
        const result = await resp.json();
        if (result.success) {{
            btn.textContent = 'Rotated \u2705';
            btn.disabled = true;
            showToast('Secret rotated in GCP Secret Manager', true);
            const badge = document.querySelector(`#finding-${{id}} .badge-rotated`);
            if (!badge) {{
                const sevBadge = document.querySelector(`#finding-${{id}} .badge-critical, #finding-${{id}} .badge-high, #finding-${{id}} .badge-medium, #finding-${{id}} .badge-low`);
                if (sevBadge) {{
                    sevBadge.insertAdjacentHTML('afterend', ' <span class="badge badge-rotated">rotated</span>');
                }}
            }}
        }} else {{
            btn.textContent = 'Failed \u274c';
            showToast('Rotation failed: ' + (result.error || 'unknown'), false);
        }}
    }} catch(e) {{
        btn.textContent = 'Error \u274c';
        showToast('Request failed', false);
    }}
}}

function showToast(msg, success) {{
    const t = document.createElement('div');
    t.className = 'toast ' + (success ? 'success' : 'error');
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 4000);
}}
</script>
""")


@app.get("/settings", response_class=HTMLResponse)
async def settings_page():
    stored_token = get_setting("gitlab_token", "")
    masked = mask_token(stored_token) if stored_token else ""
    gcp_project = get_setting("gcp_project_id", config.gcp_project_id)
    default_project = get_setting("default_project", "")
    default_branch = get_setting("default_branch", "main")
    channels = get_notification_channels()
    ch_rows = ""
    for ch in channels:
        ch_rows += "<tr><td>%s</td><td style='max-width:300px;overflow:hidden;text-overflow:ellipsis'>%s...</td><td>%s</td><td><button class='danger' onclick='deleteChannel(%d)' style='font-size:.8rem;padding:.3rem .6rem'>Delete</button></td></tr>" % (
            ch['channel_type'], ch['webhook_url'][:50], ch['notify_on'], ch['id'])
    if not ch_rows:
        ch_rows = '<tr><td colspan="4" style="text-align:center;color:#8b949e">No notification channels configured.</td></tr>'

    has_key = "Yes" if ENCRYPTION_KEY else "No (tokens stored as-is)"

    html = """
<style>
.guide-link{color:#58a6ff;cursor:pointer;font-size:.8rem;margin-left:.4rem;text-decoration:none;border-bottom:1px dashed #58a6ff;white-space:nowrap}
.guide-link:hover{color:#79c0ff}
.guide-box{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:.8rem;margin:.5rem 0 .8rem 0;font-size:.8rem;line-height:1.5;display:none}
.guide-box.open{display:block}
.guide-box ol{margin:0;padding-left:1.2rem}
.guide-box li{margin-bottom:.3rem;color:#c9d1d9}
.guide-box code{background:#21262d;padding:.1rem .3rem;border-radius:3px;font-size:.75rem;color:#d29922}
.guide-box strong{color:#f0f6fc}
</style>

<div class="card">
<h2>\u2699\ufe0f Configuration</h2>
<form id="settingsForm">
<div class="grid">
<div>
<label for="gitlab_token">GitLab Personal Access Token <span class="guide-link" onclick="toggleGuide('gitlab-guide')">(how to get)</span></label>
<input type="password" id="gitlab_token" name="gitlab_token" placeholder="glpat-..." value="__STORED_TOKEN__" autocomplete="off">
<div style="font-size:.8rem;color:#8b949e;margin-top:-.5rem;margin-bottom:.5rem">Current: __MASKED__</div>
<div id="gitlab-guide" class="guide-box">
<ol>
<li>Go to <strong>GitLab.com</strong> \u2192 click your avatar \u2192 <strong>Preferences</strong></li>
<li>Sidebar \u2192 <strong>Access Tokens</strong></li>
<li>Click <strong>Add new token</strong></li>
<li>Name it <code>secret-rotator</code></li>
<li>Expiration: <strong>No expiration</strong> (or set far future)</li>
<li>Select scopes: <strong><code>read_api</code></strong>, <strong><code>write_repository</code></strong>, <strong><code>api</code></strong></li>
<li>Click <strong>Create personal access token</strong></li>
<li>Copy the token (starts with <code>glpat-</code>) and paste it above</li>
</ol>
</div>
</div>
<div>
<label for="gcp_project_id">GCP Project ID <span class="guide-link" onclick="toggleGuide('gcp-guide')">(how to get)</span></label>
<input type="text" id="gcp_project_id" name="gcp_project_id" value="__GCP_PROJECT__">
<div id="gcp-guide" class="guide-box">
<ol>
<li>Go to <strong>console.cloud.google.com</strong></li>
<li>At the top, click the project dropdown</li>
<li>Click <strong>New Project</strong> or select an existing one</li>
<li>Find your <strong>Project ID</strong> in the project info card</li>
<li>Or run: <code>gcloud projects list</code> in your terminal</li>
<li>Paste the Project ID above</li>
</ol>
</div>
</div>
<div>
<label for="default_project">Default Project Path</label>
<input type="text" id="default_project" name="default_project" value="__DEFAULT_PROJECT__" placeholder="my-group/my-project">
<div style="font-size:.8rem;color:#8b949e;margin-top:-.5rem">The GitLab project path you scan most often</div>
</div>
<div>
<label for="default_branch">Default Branch</label>
<input type="text" id="default_branch" name="default_branch" value="__DEFAULT_BRANCH__">
</div>
</div>
<button type="submit">Save Settings</button>
<span id="settingsStatus" style="margin-left:1rem;font-size:.9rem"></span>
</form>
</div>

<div class="card">
<h2>\U0001f514 Notification Channels</h2>
<p style="color:#8b949e;font-size:.9rem;margin-bottom:1rem">Get alerted when secrets are found. Supports Slack webhooks and Discord webhooks.</p>
<form id="notifForm">
<div class="grid">
<div>
<label for="channel_type">Channel Type</label>
<select id="channel_type">
<option value="slack">Slack</option>
<option value="discord">Discord</option>
</select>
</div>
<div>
<label for="webhook_url">Webhook URL <span class="guide-link" onclick="toggleGuide('webhook-guide')">(how to get)</span></label>
<input type="url" id="webhook_url" placeholder="https://hooks.slack.com/services/...">
<div id="webhook-guide" class="guide-box">
<p style="color:#8b949e;margin-bottom:.5rem">Choose your channel type above, then follow the guide:</p>
<div id="guide-slack">
<strong>Slack:</strong>
<ol>
<li>Go to <strong>api.slack.com/apps</strong> \u2192 <strong>Create New App</strong></li>
<li>Choose <strong>From scratch</strong>, name it, pick your workspace</li>
<li>Sidebar \u2192 <strong>Incoming Webhooks</strong></li>
<li>Toggle <strong>Activate Incoming Webhooks</strong> to On</li>
<li>Click <strong>Add New Webhook to Workspace</strong></li>
<li>Select a channel and click <strong>Allow</strong></li>
<li>Copy the <strong>Webhook URL</strong> and paste it above</li>
</ol>
</div>
<div id="guide-discord" style="display:none">
<strong>Discord:</strong>
<ol>
<li>Open your Discord server \u2192 click the <strong>gear icon</strong> next to a channel</li>
<li>Go to <strong>Integrations</strong> \u2192 <strong>Webhooks</strong></li>
<li>Click <strong>Create Webhook</strong></li>
<li>Name it <code>Secret Rotator</code></li>
<li>Click <strong>Copy Webhook URL</strong></li>
<li>Paste it above</li>
</ol>
</div>
</div>
</div>
</div>
<label for="notify_on">Notify on</label>
<select id="notify_on">
<option value="critical,high">Critical &amp; High only</option>
<option value="critical,high,medium,low">All severities</option>
<option value="critical">Critical only</option>
</select>
<button type="submit" class="secondary" style="margin-top:.5rem">Add Channel</button>
</form>
<table style="margin-top:1rem"><thead><tr><th>Type</th><th>URL</th><th>Notify On</th><th></th></tr></thead><tbody>__CH_ROWS__</tbody></table>
</div>

<div class="card" style="font-size:.9rem">
<h2>\U0001f510 Encryption</h2>
<p style="color:#8b949e">Token encryption: <strong>__HAS_KEY__</strong></p>
<p style="color:#8b949e;margin-top:.5rem">Set <code style="background:#0d1117;padding:.1rem .3rem;border-radius:3px">ENCRYPTION_KEY</code> environment variable to encrypt stored tokens. Generate one with: <code style="background:#0d1117;padding:.1rem .3rem;border-radius:3px">python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"</code></p>
</div>

<script>
function toggleGuide(id) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('open');
}
function updateWebhookGuide() {
    const ct = document.getElementById('channel_type');
    const s = document.getElementById('guide-slack');
    const d = document.getElementById('guide-discord');
    if (s && d) { s.style.display = ct.value === 'slack' ? 'block' : 'none'; d.style.display = ct.value === 'discord' ? 'block' : 'none'; }
}
document.addEventListener('DOMContentLoaded', updateWebhookGuide);
document.getElementById('channel_type').onchange = updateWebhookGuide;
document.getElementById('settingsForm').onsubmit = async (e) => {
e.preventDefault();
const fd = new FormData(e.target);
const data = Object.fromEntries(fd.entries());
const resp = await fetch('/api/settings', {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
const result = await resp.json();
const status = document.getElementById('settingsStatus');
status.textContent = result.success ? '\u2713 Settings saved' : '\u2717 '+result.error;
status.className = result.success ? 'success-msg' : 'error-msg';
setTimeout(() => status.textContent = '', 3000);
};
document.getElementById('notifForm').onsubmit = async (e) => {
e.preventDefault();
const channel_type = document.getElementById('channel_type').value;
const webhook_url = document.getElementById('webhook_url').value;
const notify_on = document.getElementById('notify_on').value;
if (!webhook_url) return;
const resp = await fetch('/api/notifications', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({channel_type, webhook_url, notify_on})});
const result = await resp.json();
if(result.success) location.reload();
else alert(result.error);
};
window.deleteChannel = async (id) => {
if(!confirm('Delete this notification channel?')) return;
await fetch('/api/notifications/'+id, {method:'DELETE'});
location.reload();
};
</script>
"""
    html = html.replace("__STORED_TOKEN__", stored_token)
    html = html.replace("__MASKED__", masked)
    html = html.replace("__GCP_PROJECT__", gcp_project)
    html = html.replace("__DEFAULT_PROJECT__", default_project)
    html = html.replace("__DEFAULT_BRANCH__", default_branch)
    html = html.replace("__CH_ROWS__", ch_rows)
    html = html.replace("__HAS_KEY__", has_key)
    return page(html, active="settings")


@app.get("/webhooks", response_class=HTMLResponse)
async def webhooks_page():
    base_url = config.service_url
    webhook_url = base_url + "/api/webhook/gitlab"
    html = """
<div class="card">
<h2>\U0001f517 GitLab Webhook Integration</h2>
<p style="color:#8b949e;margin-bottom:1rem">Automatically scan your GitLab repository whenever code is pushed.</p>

<h3>Setup Instructions</h3>
<div class="code-block">
1. Go to your GitLab project \u2192 <strong>Settings</strong> \u2192 <strong>Webhooks</strong>
2. Add webhook URL:<br>
   <strong>__WEBHOOK_URL__</strong>
3. Secret token (generate one below)
4. Trigger: <strong>Push events</strong>
5. Save
</div>

<h3>Your Webhook URL</h3>
<div class="code-block" id="webhookUrl">__WEBHOOK_URL__</div>

<button class="secondary" onclick="generateSecret()">Generate Webhook Secret</button>
<span id="webhookSecret" style="margin-left:1rem;color:#58a6ff;font-family:monospace"></span>

<div style="margin-top:1rem;color:#8b949e;font-size:.9rem">
<p>When you push to GitLab, the webhook will:</p>
<ul style="margin-top:.5rem;padding-left:1.5rem">
<li>\u2713 Automatically scan the pushed branch</li>
<li>\u2713 Save results to the dashboard</li>
<li>\u2713 Send notifications if configured</li>
</ul>
</div>
</div>

<div class="card">
<h2>\U0001f4cb Recent Webhook Scans</h2>
<div id="webhookScans"><p style="color:#8b949e">Push to your GitLab repo to trigger a webhook scan.</p></div>
</div>

<script>
function generateSecret() {
const s = Array.from({length:32}, () => 'abcdefghijklmnopqrstuvwxyz0123456789'[Math.floor(Math.random()*36)]).join('');
document.getElementById('webhookSecret').textContent = s;
}
</script>
"""
    html = html.replace("__WEBHOOK_URL__", webhook_url)
    return page(html, active="webhooks")


# ── API Routes ──────────────────────────────────────────────────────

@app.get("/api/scan/stream")
async def scan_stream(project: str, branch: str = "main"):
    async def event_stream():
        try:
            yield _sse("progress", "Resolving project...")
            await asyncio.sleep(0.1)
            project_info = gl.resolve_project(project)
            if not project_info:
                yield _sse("result", {"matches": [], "files_scanned": 0, "error": f"Project {project} not found"})
                return
            pid = project_info["id"]
            yield _sse("progress", f"Listing files in {project}...")
            await asyncio.sleep(0.1)
            files = gl.list_project_files(pid, branch)
            if not files:
                yield _sse("result", {"matches": [], "files_scanned": 0, "error": "No files found"})
                return
            yield _sse("progress", f"Scanning {len(files)} files for secrets...")
            await asyncio.sleep(0.1)
            file_contents = {}
            for f in files:
                content = gl.get_file_content(pid, f["path"], branch)
                if content:
                    file_contents[f["path"]] = content
            all_matches = scan_repository(file_contents)
            flat_matches = [m for sublist in all_matches for m in sublist]
            unique = deduplicate_matches(flat_matches)
            serialized = [m.to_dict() for m in unique]
            scan_id = save_scan(project, branch, len(files), serialized)
            yield _sse("progress", f"Saving results ({len(unique)} findings)...")
            await asyncio.sleep(0.1)
            channels = get_notification_channels()
            if channels and unique:
                summary = f"{len(unique)} secret{'s' if len(unique)!=1 else ''} found in {len(files)} files"
                notify_findings(project, summary, serialized, channels)
            yield _sse("result", {"matches": serialized, "files_scanned": len(files), "scan_id": scan_id})
        except Exception as e:
            logger.exception("Scan error")
            yield _sse("result", {"matches": [], "files_scanned": 0, "error": str(e)})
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


@app.put("/api/settings")
async def update_settings(request: Request):
    try:
        body = await request.json()
        logger.info(f"Saving settings: keys={list(body.keys())}")
        token = body.get("gitlab_token", "")
        if token:
            logger.info(f"Saving gitlab_token (len={len(token)})")
            set_setting("gitlab_token", token)
            os.environ["GITLAB_TOKEN"] = token
        gcp = body.get("gcp_project_id")
        if gcp:
            logger.info(f"Saving gcp_project_id={gcp}")
            set_setting("gcp_project_id", gcp)
            os.environ["GCP_PROJECT_ID"] = gcp
        if body.get("default_project"):
            set_setting("default_project", body["default_project"])
        if body.get("default_branch"):
            set_setting("default_branch", body["default_branch"])
        return {"success": True}
    except Exception as e:
        logger.exception("Settings save failed")
        return {"success": False, "error": str(e)}


@app.post("/api/notifications")
async def add_notification(request: Request):
    body = await request.json()
    channel_type = body.get("channel_type", "slack")
    webhook_url = body.get("webhook_url", "")
    notify_on = body.get("notify_on", "critical,high")
    if not webhook_url:
        raise HTTPException(400, "webhook_url is required")
    save_notification_channel(channel_type, webhook_url, notify_on)
    return {"success": True}


@app.delete("/api/notifications/{channel_id}")
async def remove_notification(channel_id: int):
    delete_notification_channel(channel_id)
    return {"success": True}


@app.post("/api/webhook/gitlab")
async def gitlab_webhook(request: Request):
    body = await request.json()
    event = request.headers.get("X-Gitlab-Event", "")
    logger.info(f"GitLab webhook received: event={event}")
    if event not in ("Push Hook", "Tag Push Hook"):
        return {"status": "ignored", "reason": f"Unsupported event: {event}"}
    project_path = body.get("project", {}).get("path_with_namespace", "")
    ref = body.get("ref", "refs/heads/main")
    branch = ref.replace("refs/heads/", "")
    if not project_path:
        return {"status": "error", "reason": "No project path in payload"}
    logger.info(f"Webhook triggered scan: {project_path} branch={branch}")
    try:
        project_info = gl.resolve_project(project_path)
        if not project_info:
            return {"status": "error", "reason": f"Project {project_path} not found"}
        pid = project_info["id"]
        files = gl.list_project_files(pid, branch)
        file_contents = {}
        for f in files:
            content = gl.get_file_content(pid, f["path"], branch)
            if content:
                file_contents[f["path"]] = content
        all_matches = scan_repository(file_contents)
        flat_matches = [m for sublist in all_matches for m in sublist]
        unique = deduplicate_matches(flat_matches)
        serialized = [m.to_dict() for m in unique]
        scan_id = save_scan(project_path, branch, len(files), serialized)
        channels = get_notification_channels()
        if channels and unique:
            summary = f"{len(unique)} secret{'s' if len(unique)!=1 else ''} found in {len(files)} files (auto-scan)"
            notify_findings(project_path, summary, serialized, channels)
        return {"status": "ok", "scan_id": scan_id, "findings": len(unique)}
    except Exception as e:
        logger.exception("Webhook scan failed")
        return {"status": "error", "reason": str(e)}


@app.get("/api/stats")
async def api_stats():
    return get_stats()


def _sse(event_type: str, data):
    if isinstance(data, str):
        payload = {"type": event_type, "message": data}
    else:
        payload = {"type": event_type, **data}
    return f"data: {json.dumps(payload)}\n\n"


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8080"))
    uvicorn.run("app:app", host="0.0.0.0", port=port)
