#!/usr/bin/env python3
"""ZeroPhoenix Mobile v3.0 — Dedicated Mobile & Silicon Device Lab CLI/TUI."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ACTIONS_PATH = HERE / "catalog" / "mobile_actions.json"
COMBOS_PATH = HERE / "catalog" / "mobile_combos.json"


def load_mobile_catalog() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    actions = json.loads(ACTIONS_PATH.read_text(encoding="utf-8"))
    combos = json.loads(COMBOS_PATH.read_text(encoding="utf-8"))
    return actions, combos


def discover_devices() -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    if shutil.which("idevice_id"):
        res = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True, timeout=5)
        for uid in [l.strip() for l in res.stdout.splitlines() if l.strip()]:
            name = "iOS Device"
            if shutil.which("ideviceinfo"):
                nres = subprocess.run(["ideviceinfo", "-u", uid, "-k", "DeviceName"], capture_output=True, text=True, timeout=5)
                if nres.stdout.strip():
                    name = nres.stdout.strip().splitlines()[0]
            devices.append({"platform": "iOS", "id": uid, "name": name, "state": "connected"})
    if shutil.which("adb"):
        res = subprocess.run(["adb", "devices", "-l"], capture_output=True, text=True, timeout=5)
        for line in res.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                model = next((p.split(":", 1)[1] for p in parts[2:] if p.startswith("model:")), "Android Device")
                devices.append({"platform": "Android", "id": parts[0], "name": model, "state": parts[1]})
    return devices


def run_action(action: dict[str, Any], target: str = "") -> int:
    cmd = action.get("defaultArg1") or action.get("command") or ""
    if not cmd:
        print(f"No command defined for {action.get('id')}", file=sys.stderr)
        return 1
    env = os.environ.copy()
    env["ZPX_PLANE"] = "mobile"
    env["PATH"] = f"{HERE / 'scripts'}:{env.get('PATH', '')}"
    if target:
        env["ZPX_TARGET_DEVICE"] = target
    proc = subprocess.run(["/bin/bash", "-c", cmd], env=env)
    return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroPhoenix Mobile v3.0 — Silicon & Device Lab")
    parser.add_argument("--summary", action="store_true", help="Print mobile catalog summary")
    parser.add_argument("--devices", action="store_true", help="List connected USB iOS & Android devices")
    parser.add_argument("--list", action="store_true", help="List mobile categories")
    parser.add_argument("--search", type=str, help="Search mobile actions")
    parser.add_argument("--run", type=str, help="Execute mobile action by ID")
    parser.add_argument("--target", type=str, default="", help="Optional target UDID/serial")
    parser.add_argument("--self-check", action="store_true", help="Run mobile plane integrity check")
    args = parser.parse_args()

    actions, combos = load_mobile_catalog()

    if args.summary:
        cats = sorted({a["category"] for a in actions})
        print(f"ZeroPhoenix Mobile v3.0: {len(actions)} actions across {len(cats)} mobile subsystems, {len(combos)} combos")
        return 0

    if args.self_check:
        assert len(actions) > 400, f"Expected >400 mobile actions, got {len(actions)}"
        assert len(combos) >= 20, f"Expected >=20 mobile combos, got {len(combos)}"
        assert (HERE / "scripts" / "devicectl_helper.sh").is_file()
        assert (HERE / "udev" / "99-zerophoenix-mobile.rules").is_file()
        print("ZPX_MOBILE_SELF_CHECK_OK")
        return 0

    if args.devices:
        print(json.dumps(discover_devices(), indent=2))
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
            print(f"Mobile action not found: {args.run}", file=sys.stderr)
            return 2
        return run_action(match, target=args.target)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
