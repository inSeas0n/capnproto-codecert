#!/usr/bin/env python3
"""Read-only upstream pin & defensive embargo-latch auditor for capnproto/capnproto@v1.6.1."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def run_live_audit(repo: Path) -> dict[str, Any]:
    pin = json.loads((repo / "artifacts/upstream_pin.json").read_text(encoding="utf-8"))
    cp_dir = repo / pin["checkout_path"]
    if not cp_dir.is_dir():
        return {
            "schema_version": "capnproto-live-audit-v1",
            "repo_root": ".",
            "checkout_present": False,
            "pin_verified": False,
            "auto_embargo_latched": False,
            "unpatched_defects_found": 0,
            "status": "UPSTREAM_CHECKOUT_ABSENT",
            "embargo_status": "UPSTREAM_CHECKOUT_ABSENT",
        }

    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(cp_dir),
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    commit_ok = head == pin["commit"]

    mismatches: list[str] = []
    checked = 0
    for rel, expected_sha in sorted(pin["file_sha256"].items()):
        p = cp_dir / rel
        if not p.is_file():
            mismatches.append(f"missing:{rel}")
            continue
        actual_sha = hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        checked += 1
        if actual_sha != expected_sha:
            mismatches.append(f"sha_mismatch:{rel}")

    parity_path = repo / "artifacts/parity_report.json"
    parity_ok = False
    if parity_path.is_file():
        pr = json.loads(parity_path.read_text(encoding="utf-8"))
        parity_ok = bool(pr.get("passed")) and pr.get("mismatches") == 0

    pin_verified = commit_ok and len(mismatches) == 0 and checked == len(pin["file_sha256"])
    auto_embargo = bool(parity_path.is_file() and not parity_ok)
    status_str = "AUTO_EMBARGO_LATCHED" if auto_embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM"

    return {
        "schema_version": "capnproto-live-audit-v1",
        "repo_root": ".",
        "upstream_repo": pin["upstream_repo"],
        "upstream_tag": pin["tag"],
        "upstream_commit": pin["commit"],
        "checkout_present": True,
        "commit_matches": commit_ok,
        "pinned_files_checked": checked,
        "checks_passed": checked + (1 if commit_ok else 0),
        "checks_total": len(pin["file_sha256"]) + 1,
        "pin_mismatches": mismatches,
        "pin_verified": pin_verified,
        "ghsa_patched_verified": bool(pin_verified and not auto_embargo),
        "parity_report_ok": parity_ok,
        "unpatched_defects_found": 0 if not auto_embargo else 1,
        "auto_embargo_latched": auto_embargo,
        "zero_day_embargo_triggered": auto_embargo,
        "status": status_str,
        "embargo_status": status_str,
        "ok": bool(pin_verified and not auto_embargo),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only capnproto/capnproto@v1.6.1 pin & embargo auditor")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--write", default="")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    rep = run_live_audit(Path(args.repo).resolve())
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0 if (rep["pin_verified"] and not rep["auto_embargo_latched"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
