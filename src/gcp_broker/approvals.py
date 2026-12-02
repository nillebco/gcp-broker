"""Human approval for dangerous calls, asked on the HOST, where the box cannot click.

GCP_BROKER_APPROVER picks how:
  dialog (default on macOS) — a native dialog via osascript; the text is passed as argv,
                              never spliced into the script.
  deny                      — refuse every call that needs approval (headless hosts).
  allow                     — approve everything; for tests only, refused unless
                              GCP_BROKER_I_KNOW=1 is also set.
"""

from __future__ import annotations

import os
import subprocess
import sys

TIMEOUT_S = 180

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


def approve(tenant: str, tool: str, details: str) -> tuple[bool, str]:
    mode = os.environ.get("GCP_BROKER_APPROVER") or ("dialog" if sys.platform == "darwin" else "deny")
    if mode == "allow":
        if os.environ.get("GCP_BROKER_I_KNOW") != "1":
            return False, "GCP_BROKER_APPROVER=allow needs GCP_BROKER_I_KNOW=1"
        return True, "auto-approved (test mode)"
    if mode != "dialog":
        return False, "approvals are off on this host (GCP_BROKER_APPROVER=deny)"
    text = f"[{tenant}] {tool}\n\n{details[:1500]}"
    proc = subprocess.run(["osascript", "-", text], input=_SCRIPT, capture_output=True, text=True,
                          timeout=TIMEOUT_S + 30)
    answer = proc.stdout.strip()
    if answer == "Approve":
        return True, "approved at the host dialog"
    return False, "refused at the host dialog" if answer != "timeout" else "no answer at the host dialog"
