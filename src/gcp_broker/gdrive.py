"""Google Drive files the human picks, read on the host with gdrive (github.com/nillebco/gdrive).

The token never reaches the box. gdrive holds Google's drive.file permission: it reaches only the
files the human selected in the Google Picker (or that gdrive created). gdrive_pick opens the
Picker in the HOST's browser, so the human's own selection is the approval; listing and exporting
cannot see anything else in their Drive. gdrive_upload only ever CREATES a file, in the human's My
Drive, shared with no one: the human moves it where it belongs (a restricted folder) themselves.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .config import PolicyError

FILE_ID = re.compile(r"[A-Za-z0-9_-]{10,200}")
# A1 ranges: "Tracker!A:O", "Team!A1:C", "'Odd tab'!B2:B9". No functions, no other spreadsheet.
A1_RANGE = re.compile(r"(?:'[^'!]{1,100}'|[A-Za-z0-9 _&-]{1,100})(?:![A-Z]{1,3}[0-9]{0,7}(?::[A-Z]{1,3}[0-9]{0,7})?)?")
MAX_ROWS, MAX_COLS = 50, 30
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
MAX_TEXT = 200_000
PICK_TIMEOUT_S = 600
MAX_UPLOAD = 50 * 1024 * 1024
# Upload as is, or converted to a Google Doc / Sheet / Slides (gdrive's destination aliases).
CONVERT = ("gdoc", "gsheet", "gslide")


def find_exe() -> str | None:
    """gdrive on the PATH, or where `uv tool install` puts it."""
    explicit = os.environ.get("GCP_BROKER_GDRIVE")
    if explicit:
        return explicit
    found = shutil.which("gdrive")
    if found:
        return found
    default = Path.home() / ".local" / "bin" / "gdrive"
    return str(default) if default.exists() else None


class Drive:
    def __init__(self, token: Path, app_id: str | None = None, exe: str | None = None,
                 sheets: list[str] | None = None):
        """`sheets`: the host's pinned spreadsheets, the first one the default of the sheet tools. Any
        other spreadsheet the human picked works too: the pick is their approval, as for Docs."""
        self.token = token.expanduser()
        self.app_id = app_id
        self.sheets = [i for i in (sheets or []) if FILE_ID.fullmatch(i)]
        self.exe = exe or find_exe()
        if not self.exe:
            raise SystemExit("gdrive is not installed: uv tool install \"git+https://github.com/nillebco/gdrive#subdirectory=python\"")
        if not self.token.is_file():
            raise SystemExit(f"no gdrive token at {self.token}: sign in first (gdrive login ... -t {self.token})")

    def _run(self, args: list[str], cwd: str, timeout: int = 300) -> subprocess.CompletedProcess:
        # The token path comes first and the agent's values after `--` or as `--opt=value`:
        # nothing it passes can be read as another option.
        try:
            return subprocess.run([self.exe, *args], cwd=cwd, capture_output=True, text=True, timeout=timeout,
                                  check=False)
        except subprocess.TimeoutExpired as error:
            raise PolicyError(f"gdrive {args[0]} timed out after {timeout}s") from error

    @staticmethod
    def _fail(proc: subprocess.CompletedProcess) -> dict[str, Any]:
        tail = (proc.stdout + proc.stderr).strip().splitlines()[-5:]
        return {"ok": False, "error": "gdrive failed: " + " | ".join(tail)}

    def pick(self, query: str | None) -> dict[str, Any]:
        args = ["pick", "-t", str(self.token), f"--timeout={PICK_TIMEOUT_S}"]
        if query:
            args.append(f"--query={query}")
        if self.app_id:
            args.append(f"--app-id={self.app_id}")
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(args, tmp, timeout=PICK_TIMEOUT_S + 30)
        if proc.returncode != 0:
            return self._fail(proc)
        picked = []
        for line in proc.stdout.splitlines():
            m = re.match(r"Granted: (\S+)\s+(.*)$", line.strip())
            if m:
                picked.append({"id": m.group(1), "name": m.group(2)})
        return {"ok": True, "picked": picked, **({} if picked else {"note": "nothing picked"})}

    def list(self, name: str | None, since: str | None, limit: int) -> dict[str, Any]:
        if since and not DATE.fullmatch(since):
            raise PolicyError("since takes a date, YYYY-MM-DD")
        limit = max(1, min(int(limit), 100))
        args = ["list", "-t", str(self.token), "--json", f"--limit={limit}"]
        if since:
            args.append(f"--since={since}")
        if name:
            args += ["--", name]
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(args, tmp)
        if proc.returncode != 0:
            return self._fail(proc)
        files = [json.loads(line) for line in proc.stdout.splitlines() if line.startswith("{")]
        return {"ok": True, "files": files}

    def export(self, file_id: str) -> dict[str, Any]:
        if not FILE_ID.fullmatch(file_id or ""):
            raise PolicyError(f"{file_id!r} is not a Drive file id")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "doc.md"
            proc = self._run(["export", "-t", str(self.token), f"--mapping-path={Path(tmp) / 'map.json'}",
                              "--", file_id, str(out)], tmp)
            if proc.returncode != 0 or not out.exists():
                return self._fail(proc)
            text = out.read_text(errors="replace")
        truncated = len(text) > MAX_TEXT
        return {"ok": True, "id": file_id, "markdown": text[:MAX_TEXT], "truncated": truncated}

    def _token_server(self) -> str | None:
        """gdrive's upload skips its OAuth-client check only when --token-server is passed; the
        token file names its server (export and list read it from there by themselves)."""
        try:
            server = json.loads(self.token.read_text()).get("token_server")
        except (OSError, ValueError):
            return None
        return server if isinstance(server, str) and server.startswith("https://") else None

    @staticmethod
    def snapshot(path: Path, tmp: str) -> dict[str, Any]:
        """Copy the file out of the repo before anyone approves it: the box can rewrite the repo at
        any time, so what is uploaded is exactly what the human saw (name, size, sha256)."""
        if not path.is_file() or path.is_symlink():
            raise PolicyError(f"{path.name!r} is not a regular file")
        size = path.stat().st_size
        if size > MAX_UPLOAD:
            raise PolicyError(f"{path.name} is {size} bytes; uploads stop at {MAX_UPLOAD}")
        copy = Path(tmp) / "upload" / path.name
        copy.parent.mkdir()
        shutil.copyfile(path, copy)
        digest = hashlib.sha256(copy.read_bytes()).hexdigest()
        return {"copy": copy, "name": path.name, "size": copy.stat().st_size, "sha256": digest}

    def upload(self, snap: dict[str, Any], convert: str | None) -> dict[str, Any]:
        """Create a NEW file in My Drive from a snapshot (never update an earlier upload: the
        mapping file is fresh every time)."""
        copy: Path = snap["copy"]
        mime = mimetypes.guess_type(copy.name)[0] or "application/octet-stream"
        args = ["upload", "-t", str(self.token), f"--mapping-path={copy.parent.parent / 'map.json'}",
                f"--source-mimetype={mime}"]
        if convert:
            args.append(f"--destination-mimetype={convert}")
        server = self._token_server()
        if server:
            args.append(f"--token-server={server}")
        proc = self._run([*args, "--", str(copy)], str(copy.parent.parent))
        lines = proc.stdout.strip().splitlines()
        file_id = lines[-1].strip() if lines else ""
        if proc.returncode != 0 or not FILE_ID.fullmatch(file_id):
            return self._fail(proc)
        return {"ok": True, "id": file_id, "name": snap["name"], "size": snap["size"], "sha256": snap["sha256"],
                "url": f"https://drive.google.com/open?id={file_id}", "where": "My Drive, shared with no one"}

    # ------------------------------------------------------------ spreadsheets (pinned or picked)

    def sheet(self, spreadsheet_id: str | None) -> str:
        """The spreadsheet to use: `spreadsheet_id`, or the first pinned one. drive.file decides the
        rest: Google answers "not found" for a spreadsheet the human never picked."""
        sid = spreadsheet_id or (self.sheets[0] if self.sheets else "")
        if not sid:
            raise PolicyError("no default spreadsheet in this session: pass spreadsheet_id (gdrive_pick it first)")
        if not FILE_ID.fullmatch(sid):
            raise PolicyError(f"{sid!r} is not a spreadsheet id")
        return sid

    def _sheet_fail(self, proc: subprocess.CompletedProcess) -> dict[str, Any]:
        failed = self._fail(proc)
        if re.search(r"\b404\b|not found|notFound", failed["error"], re.I):
            failed["error"] += " (not picked yet? ask the human to gdrive_pick it once)"
        return failed

    @staticmethod
    def check_range(cell_range: str) -> None:
        if not A1_RANGE.fullmatch(cell_range or ""):
            raise PolicyError(f"{cell_range!r} is not an A1 range like 'Tracker!A:O'")

    @staticmethod
    def check_values(values: Any) -> list[list]:
        if not isinstance(values, list) or not values or len(values) > MAX_ROWS:
            raise PolicyError(f"values must be a list of 1 to {MAX_ROWS} rows")
        for row in values:
            if not isinstance(row, list) or len(row) > MAX_COLS:
                raise PolicyError(f"each row must be a list of at most {MAX_COLS} cells")
            if not all(v is None or isinstance(v, (str, int, float, bool)) for v in row):
                raise PolicyError("cells must be text, numbers, booleans or null")
        return values

    def sheet_read(self, sid: str, cell_range: str) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(["sheet-read", "-t", str(self.token), "--", sid, cell_range], tmp)
        if proc.returncode != 0:
            return self._sheet_fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}

    def sheet_write(self, sid: str, cell_range: str, values: list[list]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(["sheet-write", "-t", str(self.token), f"--values={json.dumps(values)}",
                              "--", sid, cell_range], tmp)
        if proc.returncode != 0:
            return self._sheet_fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}

    def sheet_append(self, sid: str, cell_range: str, values: list[list]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(["sheet-append", "-t", str(self.token), f"--values={json.dumps(values)}",
                              "--", sid, cell_range], tmp)
        if proc.returncode != 0:
            return self._sheet_fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}
