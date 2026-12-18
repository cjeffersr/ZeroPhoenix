#!/usr/bin/env python3
"""ZeroPhoenix Software v3.0 — Dedicated Host OS, Engineering & Ops CLI/TUI."""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ACTIONS_PATH = HERE / "catalog" / "software_actions.json"
COMBOS_PATH = HERE / "catalog" / "software_combos.json"


def load_software_catalog() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    actions = json.loads(ACTIONS_PATH.read_text(encoding="utf-8"))
    combos = json.loads(COMBOS_PATH.read_text(encoding="utf-8"))
    return actions, combos


def run_action(action: dict[str, Any]) -> int:
    cmd = action.get("defaultArg1") or action.get("command") or ""
    if not cmd:
        print(f"No command defined for {action.get('id')}", file=sys.stderr)
        return 1
    env = os.environ.copy()
    env["ZPX_PLANE"] = "software"
    env["PATH"] = f"{HERE / 'scripts'}:{env.get('PATH', '')}"
    proc = subprocess.run(["/bin/bash", "-c", cmd], env=env)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroPhoenix Software v3.0 — Host OS, Engineering & Ops")
    parser.add_argument("--summary", action="store_true", help="Print software catalog summary")
    parser.add_argument("--host-info", action="store_true", help="Print host platform telemetry")
    parser.add_argument("--list", action="store_true", help="List software categories")
    parser.add_argument("--search", type=str, help="Search software actions")
    parser.add_argument("--run", type=str, help="Execute software action by ID")
    parser.add_argument("--self-check", action="store_true", help="Run software plane integrity check")
    args = parser.parse_args()

    actions, combos = load_software_catalog()

    if args.summary:
        cats = sorted({a["category"] for a in actions})
        print(f"ZeroPhoenix Software v3.0: {len(actions)} actions across {len(cats)} software subsystems, {len(combos)} combos")
        return 0

    if args.self_check:
        assert len(actions) > 900, f"Expected >900 software actions, got {len(actions)}"
        assert len(combos) >= 25, f"Expected >=25 software combos, got {len(combos)}"
        assert (HERE / "scripts" / "permission_helper.sh").is_file()
        print("ZPX_SOFTWARE_SELF_CHECK_OK")
        return 0

    if args.host_info:
        info = {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "plane": "software",
        }
        print(json.dumps(info, indent=2))
        return 0

    if args.list:
        by_cat: dict[str, int] = {}
        for a in actions:
            by_cat[a["category"]] = by_cat.get(a["category"], 0) + 1
        for k, v in sorted(by_cat.items()):
            print(f"  {k:34s} {v:4d}")
        return 0

    if args.search:
        q = args.search.lower()
        hits = [a for a in actions if q in a.get("title", "").lower() or q in a.get("id", "").lower() or q in a.get("defaultArg1", "").lower()]
        for h in hits[:40]:
            print(f"{h['id']:38s} | {h['title']}")
        print(f"({len(hits)} matches)")
        return 0

    if args.run:
        match = next((a for a in actions if a.get("id") == args.run), None)
        if not match:
            print(f"Software action not found: {args.run}", file=sys.stderr)
            return 2
        return run_action(match)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
