"""Human approval for dangerous calls, asked on the HOST, where the box cannot click.

GCP_BROKER_APPROVER picks how:
  web (default on macOS and Windows) — a page on 127.0.0.1 listing pending calls with Approve / Refuse.
                           The first pending call opens it in the browser and posts a
                           notification; the page then follows new calls by itself.
  dialog                 — a native dialog via osascript (the text is argv, never script).
  deny                   — refuse every call that needs approval (headless hosts).
  allow                  — approve everything; for tests only, refused unless
                           GCP_BROKER_I_KNOW=1 is also set.

The boxes can reach every port on the host's loopback, so the page lives under a random key
that exists only on the host (handed to `open`, never logged or sent to the box): without it
nothing is shown or decided. Host and Origin headers are checked too (DNS rebinding, CSRF).
"""

from __future__ import annotations

import html
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TIMEOUT_S = 300

_SCRIPT = """
on run argv
  set theText to item 1 of argv
  try
    set r to display dialog theText with title "gcp-broker approval" buttons {"Refuse", "Approve"} ¬
      default button "Refuse" cancel button "Refuse" with icon caution giving up after %d
    if gave up of r then return "timeout"
    return button returned of r
  on error
    return "Refuse"
  end try
end run
""" % TIMEOUT_S

_NOTIFY = """
on run argv
  display notification (item 2 of argv) with title (item 1 of argv)
end run
"""


def approve(tenant: str, tool: str, details: str) -> tuple[bool, str]:
    mode = os.environ.get("GCP_BROKER_APPROVER") or ("web" if sys.platform in ("darwin", "win32") else "deny")
    if mode == "allow":
        if os.environ.get("GCP_BROKER_I_KNOW") != "1":
            return False, "GCP_BROKER_APPROVER=allow needs GCP_BROKER_I_KNOW=1"
        return True, "auto-approved (test mode)"
    if mode == "web":
        return _web().ask(tenant, tool, details)
    if mode != "dialog":
        return False, "approvals are off on this host (GCP_BROKER_APPROVER=deny)"
    text = f"[{tenant}] {tool}\n\n{details[:1500]}"
    proc = subprocess.run(["osascript", "-", text], input=_SCRIPT, capture_output=True, text=True,
                          timeout=TIMEOUT_S + 30)
    answer = proc.stdout.strip()
    if answer == "Approve":
        return True, "approved at the host dialog"
    return False, "refused at the host dialog" if answer != "timeout" else "no answer at the host dialog"


# ---------------------------------------------------------------- web approver

_PAGE = """<!doctype html><meta charset="utf-8"><title>gcp-broker approvals</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#fff;--fg:#1b1b1b;--muted:#666;--card:#f6f6f4;--line:#ddd;--ok:#1f7a3a;--no:#a33}
@media (prefers-color-scheme:dark){:root{--bg:#161616;--fg:#eee;--muted:#999;--card:#222;--line:#333;--ok:#3fae5f;--no:#d66}}
body{background:var(--bg);color:var(--fg);font:15px/1.45 -apple-system,system-ui,sans-serif;margin:0;padding:24px 16px;max-width:760px;margin:auto}
h1{font-size:18px;margin:0 0 4px}.sub{color:var(--muted);margin:0 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:0 0 12px}
.tool{font-weight:600}.who{color:var(--muted);font-size:13px}
pre{white-space:pre-wrap;word-break:break-word;font:13px/1.4 ui-monospace,Menlo,monospace;margin:10px 0}
button{font:inherit;padding:7px 16px;border-radius:7px;border:1px solid var(--line);cursor:pointer;margin-right:8px}
.ok{background:var(--ok);color:#fff;border-color:var(--ok)}.no{background:transparent;color:var(--no);border-color:var(--no)}
.empty{color:var(--muted)}.done{color:var(--muted);font-size:13px}
</style>
<h1>gcp-broker approvals</h1><p class="sub">__WHO__ · a call waits up to __TIMEOUT__ s, then is refused</p>
<div id="list"></div><div id="log"></div>
<script>
const base = location.pathname.replace(/\\/$/, "");
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
async function refresh() {
  try {
    const r = await fetch(base + "/pending", {cache: "no-store"});
    const items = await r.json();
    document.getElementById("list").innerHTML = items.length ? items.map(i =>
      `<div class="card"><div class="tool">${esc(i.tool)}</div><div class="who">${esc(i.tenant)} · ${esc(i.age)} s ago</div>
       <pre>${esc(i.details)}</pre>
       <button class="ok" onclick="decide('${i.id}',true)">Approve</button>
       <button class="no" onclick="decide('${i.id}',false)">Refuse</button></div>`).join("")
      : '<p class="empty">Nothing waiting.</p>';
    document.title = items.length ? `(${items.length}) gcp-broker approvals` : "gcp-broker approvals";
  } catch (e) { document.getElementById("list").innerHTML = '<p class="empty">The broker has stopped.</p>'; }
}
async function decide(id, ok) {
  await fetch(base + "/decide", {method: "POST", headers: {"Content-Type": "application/json"},
                                 body: JSON.stringify({id, approve: ok})});
  refresh();
}
refresh(); setInterval(refresh, 1500);
</script>
"""


class _Pending:
    def __init__(self, tenant: str, tool: str, details: str):
        self.id = secrets.token_hex(8)
        self.tenant, self.tool, self.details = tenant, tool, details
        self.at = time.time()
        self.event = threading.Event()
        self.approved = False


class _WebApprover:
    def __init__(self) -> None:
        self.key = secrets.token_urlsafe(32)
        self.pending: dict[str, _Pending] = {}
        self.lock = threading.Lock()
        self.last_poll = 0.0
        approver = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # the key is in every path: never log requests
                pass

            def _allowed(self) -> bool:
                host = self.headers.get("Host", "")
                if host not in (f"127.0.0.1:{approver.port}", f"localhost:{approver.port}"):
                    return False
                prefix = f"/{approver.key}"
                return secrets.compare_digest(self.path[:len(prefix)].encode(), prefix.encode()) and \
                    self.path[len(prefix):len(prefix) + 1] in ("", "/")

            def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", f"{ctype}; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if not self._allowed():
                    return self._send(404, "{}")
                rest = self.path[len(approver.key) + 1:].strip("/")
                if rest == "":
                    page = _PAGE.replace("__TIMEOUT__", str(TIMEOUT_S)).replace(
                        "__WHO__", html.escape(f"pid {os.getpid()}"))
                    return self._send(200, page, "text/html")
                if rest == "pending":
                    approver.last_poll = time.time()
                    now = time.time()
                    with approver.lock:
                        items = [{"id": p.id, "tenant": p.tenant, "tool": p.tool, "details": p.details[:4000],
                                  "age": int(now - p.at)} for p in approver.pending.values()]
                    return self._send(200, json.dumps(items))
                return self._send(404, "{}")

            def do_POST(self):
                origin = self.headers.get("Origin", "")
                if not self._allowed() or origin not in (f"http://127.0.0.1:{approver.port}",
                                                         f"http://localhost:{approver.port}"):
                    return self._send(404, "{}")
                if self.path[len(approver.key) + 1:].strip("/") != "decide":
                    return self._send(404, "{}")
                try:
                    body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 10_000)))
                except (ValueError, json.JSONDecodeError):
                    return self._send(400, "{}")
                with approver.lock:
                    item = approver.pending.get(str(body.get("id")))
                if item:
                    item.approved = body.get("approve") is True
                    item.event.set()
                return self._send(200, json.dumps({"ok": bool(item)}))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/{self.key}/"

    def _announce(self, tenant: str, tool: str) -> None:
        if sys.platform == "win32":
            if time.time() - self.last_poll > 5:  # no page is watching: open one
                os.startfile(self.url)  # noqa: S606 (our own loopback URL)
            return
        if sys.platform != "darwin":
            return
        subprocess.run(["osascript", "-", "gcp-broker approval", f"[{tenant}] {tool} is waiting for you"],
                       input=_NOTIFY, capture_output=True, text=True, timeout=10)
        if time.time() - self.last_poll > 5:  # no page is watching: open one
            subprocess.run(["open", self.url], capture_output=True, timeout=10)

    def ask(self, tenant: str, tool: str, details: str) -> tuple[bool, str]:
        item = _Pending(tenant, tool, details)
        with self.lock:
            self.pending[item.id] = item
        try:
            self._announce(tenant, tool)
            if not item.event.wait(TIMEOUT_S):
                return False, "no answer on the approval page"
            return (True, "approved on the approval page") if item.approved else (False, "refused on the approval page")
        finally:
            with self.lock:
                self.pending.pop(item.id, None)


_approver: _WebApprover | None = None
_approver_lock = threading.Lock()


def _web() -> _WebApprover:
    global _approver
    with _approver_lock:
        if _approver is None:
            _approver = _WebApprover()
        return _approver
