"""Google Drive files the human picks, read on the host with gdrive (github.com/nillebco/gdrive).

The token never reaches the box. gdrive holds Google's drive.file permission: it reaches only the
files the human selected in the Google Picker (or that gdrive created). gdrive_pick opens the
Picker in the HOST's browser, so the human's own selection is the approval; listing and exporting
cannot see anything else in their Drive.
"""

from __future__ import annotations

import json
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
        """`sheets`: the spreadsheet ids sheet_read / sheet_write may touch (pinned by the host)."""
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

    # ------------------------------------------------------------ pinned spreadsheets

    def sheet(self, spreadsheet_id: str | None) -> str:
        sid = spreadsheet_id or (self.sheets[0] if self.sheets else "")
        if sid not in self.sheets:
            raise PolicyError(f"spreadsheet {sid!r} is not one this session may use ({', '.join(self.sheets) or 'none'})")
        return sid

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
            return self._fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}

    def sheet_write(self, sid: str, cell_range: str, values: list[list]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(["sheet-write", "-t", str(self.token), f"--values={json.dumps(values)}",
                              "--", sid, cell_range], tmp)
        if proc.returncode != 0:
            return self._fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}

    def sheet_append(self, sid: str, cell_range: str, values: list[list]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            proc = self._run(["sheet-append", "-t", str(self.token), f"--values={json.dumps(values)}",
                              "--", sid, cell_range], tmp)
        if proc.returncode != 0:
            return self._fail(proc)
        return {"ok": True, **json.loads(proc.stdout.strip().splitlines()[-1])}
