"""Zero-dependency HTTP control plane & Web Approval Queue UI for agent-gate."""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .gate import AgentGate

MAX_BODY_BYTES = 1024 * 1024
_ACTION_ROUTE_RE = re.compile(r"^/api/actions/([A-Za-z0-9\-_]+)/(approve|reject)$")


def render_dashboard_html(gate: AgentGate) -> str:
    coffee_url = html.escape(gate.coffee_url, quote=True)
    version = html.escape(__version__)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>agent-gate — AI Agent Firewall &amp; Approval Queue</title>
<style>
  :root {{
    --bg: #0b0e14; --card: #121722; --border: #232b3d; --text: #e6edf7; --muted: #8b98b0;
    --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; --coffee: #ffdd00;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; padding: 24px 18px 48px; }}
  header {{ display: flex; flex-wrap: wrap; gap: 14px; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0; font-size: 1.45rem; }}
  header p {{ margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }}
  .badge {{ font-size: 0.72rem; padding: 2px 8px; border-radius: 999px; background: #182334; color: var(--accent); border: 1px solid #26364d; margin-left: 6px; }}
  .coffee-btn {{ display: inline-flex; align-items: center; gap: 6px; background: var(--coffee); color: #111318; text-decoration: none; font-weight: 700; font-size: 0.88rem; padding: 9px 15px; border-radius: 10px; }}
  .grid {{ display: grid; grid-template-columns: 1.15fr 1fr; gap: 16px; margin-bottom: 18px; }}
  @media (max-width: 820px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }}
  .card h2 {{ margin: 0 0 12px; font-size: 1.02rem; display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
  .pill {{ font-size: 0.72rem; padding: 2px 9px; border-radius: 999px; font-weight: 700; }}
  .pill.ok {{ background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.3); }}
  .pill.warn {{ background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid rgba(245,158,11,.3); }}
  .pill.bad {{ background: rgba(239,68,68,.16); color: #f87171; border: 1px solid rgba(239,68,68,.3); }}
  .item {{ border: 1px solid var(--border); background: #0d121c; border-radius: 10px; padding: 10px 12px; margin-bottom: 10px; }}
  .item-top {{ display: flex; justify-content: space-between; gap: 8px; align-items: center; font-weight: 600; font-size: 0.9rem; }}
  .meta {{ font-size: 0.78rem; color: var(--muted); margin-top: 4px; word-break: break-word; }}
  .btns {{ display: flex; gap: 8px; margin-top: 8px; }}
  button {{ font: inherit; font-size: 0.82rem; font-weight: 600; border-radius: 8px; border: 0; padding: 7px 12px; cursor: pointer; }}
  button.approve {{ background: var(--ok); color: #051b0e; }}
  button.reject {{ background: #2a181c; color: #fca5a5; border: 1px solid rgba(239,68,68,.35); }}
  button.primary {{ background: var(--accent); color: #06131f; }}
  input, select {{ width: 100%; background: #0a0e16; color: var(--text); border: 1px solid var(--border); border-radius: 9px; padding: 8px 10px; margin-bottom: 8px; font: inherit; font-size: 0.88rem; }}
  label {{ display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.8rem; }}
  th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ font-size: 0.78rem; color: #cbd5e1; }}
  footer {{ margin-top: 24px; padding-top: 14px; border-top: 1px solid var(--border); display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; font-size: 0.8rem; color: var(--muted); }}
  footer a {{ color: var(--accent); text-decoration: none; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>agent-gate <span class="badge">v{version}</span></h1>
      <p>Zero-dependency Human-in-the-Loop Firewall &amp; SHA-256 Tamper-Evident Audit Trail for AI Agents</p>
    </div>
    <a class="coffee-btn" href="{coffee_url}" target="_blank" rel="noopener noreferrer">☕ Buy Me a Coffee</a>
  </header>

  <section class="grid">
    <div class="card">
      <h2>Pending Human Approvals <span class="pill warn" id="pend-count">0</span></h2>
      <div id="pending-list">Loading queue...</div>
    </div>

    <div class="card">
      <h2>Live Policy Simulator</h2>
      <label for="sim-type">Action Type</label>
      <input id="sim-type" value="shell_exec" placeholder="e.g., send_email, read_file, shell_exec">
      <label for="sim-target">Target / Command</label>
      <input id="sim-target" value="git push --force origin main" placeholder="e.g., DROP TABLE users">
      <button class="primary" onclick="runSim()">Evaluate &amp; Log</button>
      <div id="sim-out" class="meta" style="margin-top:10px;">Try <code>rm -rf /</code> (DENY), <code>send_email</code> (APPROVAL), or <code>read_file</code> (ALLOW).</div>
    </div>
  </section>

  <section class="card">
    <h2>SHA-256 Hash-Chained Audit Log <span class="pill ok" id="chain-badge">VERIFYING...</span></h2>
    <table>
      <thead><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Decision</th><th>Rule</th><th>Hash</th></tr></thead>
      <tbody id="audit-body"><tr><td colspan="7">Loading...</td></tr></tbody>
    </table>
  </section>

  <footer>
    <div>MIT License · Open-source by <a href="https://github.com/hexaforge-ai/agent-gate" target="_blank" rel="noopener noreferrer">HexaForge</a> · Also try <a href="https://github.com/hexaforge-ai/free-llm-router" target="_blank" rel="noopener noreferrer">free-llm-router</a></div>
    <div>Protecting your prod DB? <a href="{coffee_url}" target="_blank" rel="noopener noreferrer">☕ Buy Me a Coffee</a></div>
  </footer>
</div>
<script>
function esc(s) {{ return String(s??'').replace(/[&<>"']/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c])); }}
async function refresh() {{
  const [pRes, aRes] = await Promise.all([fetch('/api/pending'), fetch('/api/audit?limit=15')]);
  const pend = await pRes.json();
  const audit = await aRes.json();
  document.getElementById('pend-count').textContent = pend.pending_count;
  const plist = document.getElementById('pending-list');
  if (!pend.actions.length) {{
    plist.innerHTML = '<div class="meta">Queue is clean — no AI actions waiting for approval.</div>';
  }} else {{
    plist.innerHTML = pend.actions.map(a =>
      '<div class="item">' +
      '<div class="item-top"><span>' + esc(a.action_type) + '</span><span class="pill warn">' + esc(a.risk_level) + '</span></div>' +
      '<div class="meta"><code>' + esc(a.target || '(no target)') + '</code><br>' + esc(a.reason) + ' · ID: <code>' + esc(a.id) + '</code></div>' +
      '<div class="btns">' +
        '<button class="approve" onclick="decide(\\'' + esc(a.id) + '\\',\\'approve\\')">Approve</button>' +
        '<button class="reject" onclick="decide(\\'' + esc(a.id) + '\\',\\'reject\\')">Reject</button>' +
      '</div></div>'
    ).join('');
  }}
  const cb = document.getElementById('chain-badge');
  if (audit.chain && audit.chain.ok) {{
    cb.className = 'pill ok'; cb.textContent = 'CHAIN VERIFIED (' + audit.chain.total + ')';
  }} else {{
    cb.className = 'pill bad'; cb.textContent = 'CHAIN BROKEN #' + (audit.chain ? audit.chain.broken_seq : '?');
  }}
  document.getElementById('audit-body').innerHTML = (audit.entries||[]).map(e =>
    '<tr><td>' + e.seq + '</td><td>' + esc(e.ts.slice(11,19)) + '</td><td>' + esc(e.actor) + '</td>' +
    '<td><code>' + esc(e.action_type) + '</code></td><td>' + esc(e.decision) + '</td>' +
    '<td><code>' + esc(e.rule_id) + '</code></td><td><code>' + esc(e.entry_hash.slice(0,10)) + '…</code></td></tr>'
  ).join('') || '<tr><td colspan="7">No audit events yet.</td></tr>';
}}
async function decide(id, verb) {{
  await fetch('/api/actions/' + encodeURIComponent(id) + '/' + verb, {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}}, body: JSON.stringify({{note: 'via web UI'}})
  }});
  refresh();
}}
async function runSim() {{
  const action_type = document.getElementById('sim-type').value.trim();
  const target = document.getElementById('sim-target').value.trim();
  const res = await fetch('/api/evaluate', {{
    method: 'POST', headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{action_type, target, actor: 'simulator'}})
  }});
  const d = await res.json();
  document.getElementById('sim-out').textContent = 'Decision: ' + d.decision.toUpperCase() + ' (' + d.rule_id + ') — ' + d.reason + (d.action_id ? ' · queued ' + d.action_id : '');
  refresh();
}}
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>
"""


def make_handler(gate: AgentGate) -> type[BaseHTTPRequestHandler]:
    class GateHTTPHandler(BaseHTTPRequestHandler):
        server_version = f"agent-gate/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            if length == 0:
                return {}
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                return data if isinstance(data, dict) else None
            except Exception:
                return None

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                page = render_dashboard_html(gate).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            if path == "/health":
                self._send_json(200, {"status": "ok", "version": __version__, "audit": gate.verify_audit()})
                return
            if path == "/api/rules":
                self._send_json(200, {"ok": True, "rules": gate.policy.export_rules()})
                return
            if path == "/api/pending":
                self._send_json(200, gate.store.list_actions(status="pending"))
                return
            if path == "/api/audit":
                self._send_json(200, gate.store.get_audit_log(limit=40))
                return
            if path == "/api/audit/verify":
                self._send_json(200, gate.verify_audit())
                return
            self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            body = self._read_json()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON request body."})
                return
            if path == "/api/evaluate":
                action_type = str(body.get("action_type") or "").strip()
                if not action_type:
                    self._send_json(400, {"ok": False, "error": "'action_type' is required."})
                    return
                res = gate.evaluate(
                    action_type,
                    target=str(body.get("target") or ""),
                    payload=body.get("payload") if isinstance(body.get("payload"), dict) else None,
                    actor=str(body.get("actor") or "agent"),
                )
                self._send_json(200, res)
                return
            m = _ACTION_ROUTE_RE.match(path)
            if m:
                action_id, verb = m.group(1), m.group(2)
                note = str(body.get("note") or "")
                res = gate.approve(action_id, note=note) if verb == "approve" else gate.reject(action_id, note=note)
                self._send_json(200 if res.get("ok") else 404, res)
                return
            self._send_json(404, {"ok": False, "error": f"Unknown endpoint: {path}"})

    return GateHTTPHandler


def create_server(gate: AgentGate, host: str = "127.0.0.1", port: int = 8788) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(gate))
