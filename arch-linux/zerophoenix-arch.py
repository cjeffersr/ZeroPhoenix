#!/usr/bin/env python3
"""
ZeroPhoenix Command Deck — Arch Linux Native TUI & CLI Edition
Supports:
  - Live multi-device detection & target selection (iOS usbmux/pymobiledevice3 + Android ADB)
  - 1,370+ curated catalog actions + Arch Linux native systemd/pacman/kernel/USB actions
  - 50 multi-step combo pipelines with live timing
  - Raw, Structured (JSON/KV), and Diff output views
  - Direct C++23 `zerophoenix` engine dispatch
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ARCH_NATIVE_ACTIONS = [
    {"id": "arch.pacman_orphans", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: List Orphan Packages (pacman -Qtdq)",
     "defaultArg1": "pacman -Qtdq 2>/dev/null || echo 'No orphan packages'"},
    {"id": "arch.pacman_updates", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Check Pending Updates (checkupdates / pacman -Qu)",
     "defaultArg1": "command -v checkupdates >/dev/null && checkupdates || pacman -Qu 2>/dev/null || echo 'System up to date'"},
    {"id": "arch.systemd_failed", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Failed systemd Units & usbmuxd Status",
     "defaultArg1": "systemctl --failed --no-pager; echo '--- usbmuxd ---'; systemctl status usbmuxd --no-pager 2>&1 || true"},
    {"id": "arch.journal_errors", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Recent Kernel & Journal Errors (journalctl -p err)",
     "defaultArg1": "journalctl -p err -n 40 --no-pager 2>&1"},
    {"id": "arch.usb_devices", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: USB Topology & Mobile Devices (lsusb -tv)",
     "defaultArg1": "lsusb; echo '--- TREE ---'; lsusb -t"},
    {"id": "arch.net_sockets", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Listening Sockets & Interfaces (ss -tulpn)",
     "defaultArg1": "ip -br addr; echo '--- LISTEN ---'; ss -tulpn"},
    {"id": "arch.storage_lsblk", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Block Devices, NVMe & Filesystems (lsblk -f)",
     "defaultArg1": "lsblk -f && echo '--- DF ---' && df -hT"},
    {"id": "arch.kernel_uname", "category": "Arch Linux System", "backend": "shell",
     "title": "Arch: Kernel, CPU & Memory Summary",
     "defaultArg1": "uname -a && lscpu | head -n 20 && free -h"},
]


def find_resource(filename: str) -> Path | None:
    here = Path(__file__).resolve().parent
    candidates = [
        here.parent / "resources" / filename,
        here / filename,
        Path("/usr/share/zerophoenix") / filename,
        Path("/usr/local/share/zerophoenix") / filename,
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def find_zpx_binary() -> str:
    here = Path(__file__).resolve().parent
    for cand in [
        here.parent / "zerophoenix",
        Path("/usr/bin/zerophoenix"),
        Path("/usr/local/bin/zerophoenix"),
    ]:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which("zerophoenix") or "zerophoenix"


def detect_devices() -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    seen: set[str] = set()
    # iOS via idevice_id
    if shutil.which("idevice_id"):
        try:
            r = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True, timeout=3)
            for line in r.stdout.splitlines():
                udid = line.strip()
                if udid and udid not in seen:
                    seen.add(udid)
                    devices.append({"kind": "iOS", "id": udid, "label": f"iOS {udid[:12]}…"})
        except Exception:
            pass
    # Android via adb
    if shutil.which("adb"):
        try:
            r = subprocess.run(["adb", "devices", "-l"], capture_output=True, text=True, timeout=3)
            for line in r.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "device" and parts[0] not in seen:
                    serial = parts[0]
                    model = next((p.split(":", 1)[1] for p in parts[2:] if p.startswith("model:")), "Android")
                    seen.add(serial)
                    devices.append({"kind": "Android", "id": serial, "label": f"{model} ({serial})"})
        except Exception:
            pass
    return devices


def parse_structured(text: str) -> list[tuple[str, str]]:
    stripped = text.strip()
    rows: list[tuple[str, str]] = []
    if not stripped:
        return rows
    if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
        try:
            obj = json.loads(stripped)
            def walk(val: Any, prefix: str = "") -> None:
                if isinstance(val, dict):
                    for k, v in val.items():
                        walk(v, f"{prefix}.{k}" if prefix else str(k))
                elif isinstance(val, list):
                    for idx, item in enumerate(val):
                        walk(item, f"{prefix}[{idx}]")
                else:
                    rows.append((prefix or "value", str(val)))
            walk(obj)
            return rows
        except Exception:
            pass
    for idx, line in enumerate(stripped.splitlines(), 1):
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            rows.append((k.strip(), v.strip()))
        elif "=" in line:
            k, v = line.split("=", 1)
            rows.append((k.strip(), v.strip()))
        else:
            rows.append((f"L{idx}", line))
    return rows


def render_diff(prev: str, curr: str) -> str:
    diff = list(difflib.unified_diff(
        prev.splitlines(), curr.splitlines(),
        fromfile="previous_run", tofile="current_run", lineterm=""
    ))
    return "\n".join(diff) if diff else "(no changes between previous and current run)"


def run_shell(cmd: str, target_device: str = "") -> tuple[int, str, int]:
    resolved = cmd.replace("{arg2}", shlex.quote(target_device)) if target_device else cmd.replace("{arg2}", "")
    env = os.environ.copy()
    env["ZPX_UNRESTRICTED"] = "1"
    start = time.monotonic()
    proc = subprocess.run(["/bin/bash", "-lc", resolved], env=env, capture_output=True, text=True)
    ms = int((time.monotonic() - start) * 1000)
    return proc.returncode, (proc.stdout + proc.stderr).strip(), ms


def load_catalog() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    cat_path = find_resource("zpx_actions_catalog.json")
    cmb_path = find_resource("zpx_combos.json")
    actions = list(ARCH_NATIVE_ACTIONS)
    if cat_path:
        actions.extend(json.loads(cat_path.read_text()))
    combos = json.loads(cmb_path.read_text()) if cmb_path else []
    return actions, combos


def interactive_loop(actions: list[dict[str, Any]], combos: list[dict[str, Any]]) -> int:
    prev_out = ""
    last_out = ""
    target_device = ""
    print(f"ZeroPhoenix Arch Linux Command Deck | {len(actions)} actions | {len(combos)} combos")
    print("Commands: devices | target <id> | search <q> | run <action_id> | combos | combo <combo_id> | sh <cmd> | structured | diff | quit")
    while True:
        prompt = f"zpx-arch[{target_device[:10] if target_device else 'host'}]> "
        try:
            raw = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not raw:
            continue
        if raw in ("quit", "exit", "q"):
            return 0
        if raw == "devices":
            devs = detect_devices()
            if not devs:
                print("(no USB iOS or Android devices detected)")
            for d in devs:
                print(f"  [{d['kind']}] {d['label']}  ->  {d['id']}")
        elif raw.startswith("target "):
            target_device = raw.split(" ", 1)[1].strip()
            print(f"Active target device set to: {target_device or '(none)'}")
        elif raw.startswith("search "):
            q = raw.split(" ", 1)[1].strip().lower()
            matches = [a for a in actions if q in a["id"].lower() or q in a["title"].lower() or q in a.get("category", "").lower()]
            for a in matches[:30]:
                print(f"  {a['id']:34s} | {a['category']:28s} | {a['title']}")
            print(f"({len(matches)} matches; showing up to 30)")
        elif raw == "combos":
            for c in combos:
                print(f"  {c['id']:32s} ({len(c['steps'])} steps) | {c['title']}")
        elif raw.startswith("run "):
            aid = raw.split(" ", 1)[1].strip()
            act = next((a for a in actions if a["id"] == aid), None)
            if not act:
                print(f"Action not found: {aid}")
                continue
            prev_out = last_out
            if act.get("backend") == "zerophoenix":
                zpx = find_zpx_binary()
                cmd = f"{shlex.quote(zpx)} --unrestricted --cmd {shlex.quote(act['toolName'])} {shlex.quote(act.get('defaultArg1', ''))} {shlex.quote(target_device)}"
            else:
                cmd = act.get("defaultArg1", "")
            rc, out, ms = run_shell(cmd, target_device)
            last_out = out
            print(out or "(no output)")
            print(f"[exit {rc} · {ms}ms]")
        elif raw.startswith("combo "):
            cid = raw.split(" ", 1)[1].strip()
            cmb = next((c for c in combos if c["id"] == cid), None)
            if not cmb:
                print(f"Combo not found: {cid}")
                continue
            prev_out = last_out
            acc = []
            for idx, step in enumerate(cmb["steps"], 1):
                rc, out, ms = run_shell(step["command"], target_device)
                hdr = f"=== [{idx}/{len(cmb['steps'])}] {step['title']} (exit {rc} · {ms}ms) ==="
                print(hdr)
                print(out or "(no output)")
                acc.append(hdr + "\n" + out)
                if cmb.get("stopOnError") and rc != 0:
                    break
            last_out = "\n".join(acc)
        elif raw.startswith("sh "):
            prev_out = last_out
            rc, out, ms = run_shell(raw[3:], target_device)
            last_out = out
            print(out or "(no output)")
            print(f"[exit {rc} · {ms}ms]")
        elif raw == "structured":
            for k, v in parse_structured(last_out):
                print(f"  {k:32s} : {v}")
        elif raw == "diff":
            print(render_diff(prev_out, last_out))
        else:
            print("Unknown command. Try: devices | search <q> | run <id> | combos | combo <id> | sh <cmd> | structured | diff | quit")


def main() -> int:
    parser = argparse.ArgumentParser(description="ZeroPhoenix Arch Linux Command Deck")
    parser.add_argument("--summary", action="store_true", help="Print catalog & combo counts and exit")
    parser.add_argument("--self-check", action="store_true", help="Verify structured parser & diff engine")
    parser.add_argument("--run", metavar="ACTION_ID", help="Execute a single catalog action by ID")
    parser.add_argument("--combo", metavar="COMBO_ID", help="Execute a combo pipeline by ID")
    parser.add_argument("--device", default="", help="Target iOS UDID or Android serial")
    args = parser.parse_args()

    actions, combos = load_catalog()
    if args.summary:
        print(f"ZeroPhoenix Arch Linux Ready: {len(actions)} actions ({len(ARCH_NATIVE_ACTIONS)} Arch-native), {len(combos)} combos")
        return 0
    if args.self_check:
        rows = parse_structured('{"engine":"ZeroPhoenix","arch":"linux","caps":{"pty_mb":32}}')
        assert ("caps.pty_mb", "32") in rows
        d = render_diff("line1\nold\n", "line1\nnew\n")
        assert "-old" in d and "+new" in d
        print("ARCH_TUI_SELF_CHECK_OK")
        return 0
    if args.run:
        act = next((a for a in actions if a["id"] == args.run), None)
        if not act:
            print(f"Action not found: {args.run}", file=sys.stderr)
            return 2
        rc, out, _ = run_shell(act.get("defaultArg1", ""), args.device)
        print(out)
        return rc
    if args.combo:
        cmb = next((c for c in combos if c["id"] == args.combo), None)
        if not cmb:
            print(f"Combo not found: {args.combo}", file=sys.stderr)
            return 2
        overall = 0
        for idx, step in enumerate(cmb["steps"], 1):
            rc, out, ms = run_shell(step["command"], args.device)
            print(f"=== [{idx}/{len(cmb['steps'])}] {step['title']} (exit {rc} · {ms}ms) ===")
            print(out or "(no output)")
            if rc != 0:
                overall = rc
                if cmb.get("stopOnError"):
                    break
        return overall
    return interactive_loop(actions, combos)


if __name__ == "__main__":
    raise SystemExit(main())
