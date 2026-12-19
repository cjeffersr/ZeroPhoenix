#!/usr/bin/env python3
"""ZeroPhoenix v3.0 Pack & Subsystem Readiness Verifier."""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

VALID_PRIVILEGES = {"user", "root_elevated"}
VALID_MODES = {"read", "write", "read_write"}
VALID_TCC = {"none", "full_disk_access", "local_network", "bluetooth", "automation"}
STUB_MARKERS = ("TODO", "FIXME", "STUB", "PLACEHOLDER", "not implemented")


def resolve_binary(name: str, extra_dirs: list[Path]) -> str | None:
    for d in extra_dirs:
        candidate = d / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def validate_pack(pack_path: Path, extra_dirs: list[Path], run_smoke: bool) -> dict[str, Any]:
    data = json.loads(pack_path.read_text(encoding="utf-8"))
    pack_id = data["pack_id"]
    subsystems = data.get("subsystems", [])

    results: list[dict[str, Any]] = []
    schema_errors: list[str] = []
    total_actions = 0
    read_actions = 0
    write_actions = 0
    ready_count = 0

    for sub in subsystems:
        sid = sub.get("id", "<missing-id>")
        actions = sub.get("actions", [])
        if not actions:
            schema_errors.append(f"{sid}: has 0 actions")

        deps = sub.get("dependencies", [])
        missing_deps = [d for d in deps if resolve_binary(d, extra_dirs) is None]

        sub_priv = sub.get("privilege", "user")
        sub_tcc = sub.get("tcc", "none")
        if sub_priv not in VALID_PRIVILEGES:
            schema_errors.append(f"{sid}: invalid privilege '{sub_priv}'")
        if sub_tcc not in VALID_TCC:
            schema_errors.append(f"{sid}: invalid tcc '{sub_tcc}'")

        for act in actions:
            total_actions += 1
            mode = act.get("mode", "read")
            if mode not in VALID_MODES:
                schema_errors.append(f"{sid}/{act.get('id')}: invalid mode '{mode}'")
            if mode == "read":
                read_actions += 1
            else:
                write_actions += 1
            cmd = act.get("command", "").strip()
            if not cmd:
                schema_errors.append(f"{sid}/{act.get('id')}: empty command")
            for marker in STUB_MARKERS:
                if marker in cmd.upper():
                    schema_errors.append(f"{sid}/{act.get('id')}: contains stub marker '{marker}'")

        smoke_status = "skipped"
        smoke_cmd = sub.get("smoke_test", "").strip()
        if not smoke_cmd:
            schema_errors.append(f"{sid}: missing smoke_test")
        elif run_smoke and not missing_deps:
            try:
                proc = subprocess.run(
                    ["/bin/bash", "-lc", smoke_cmd],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                smoke_status = "pass" if proc.returncode == 0 else f"fail({proc.returncode})"
            except Exception as exc:
                smoke_status = f"error({exc})"

        status = "READY" if not missing_deps else "MISSING_DEP"
        if status == "READY":
            ready_count += 1

        results.append({
            "id": sid,
            "name": sub.get("name", sid),
            "status": status,
            "privilege": sub_priv,
            "tcc": sub_tcc,
            "action_count": len(actions),
            "missing_dependencies": missing_deps,
            "smoke_test": smoke_status,
        })

    return {
        "pack_id": pack_id,
        "title": data.get("title", pack_id),
        "domain": data.get("domain", ""),
        "subsystem_count": len(subsystems),
        "ready_subsystems": ready_count,
        "total_actions": total_actions,
        "read_actions": read_actions,
        "write_actions": write_actions,
        "schema_errors": schema_errors,
        "subsystems": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify ZeroPhoenix packs and standalone dependencies.")
    parser.add_argument("--catalog-dir", required=True, type=Path)
    parser.add_argument("--venv-bin", type=Path, default=None)
    parser.add_argument("--bundle-bin", type=Path, default=None)
    parser.add_argument("--run-smoke", action="store_true")
    parser.add_argument("--strict-schema", action="store_true")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    extra_dirs: list[Path] = []
    for d in (
        args.venv_bin,
        args.bundle_bin,
        Path("/opt/homebrew/bin"),
        Path("/opt/homebrew/opt/llvm/bin"),
        Path("/Library/Apple/usr/bin"),
        Path("/usr/local/bin"),
    ):
        if d and d.is_dir():
            extra_dirs.append(d)

    packs_dir = args.catalog_dir / "packs"
    pack_files = sorted(packs_dir.glob("*.json"))
    if not pack_files:
        print(f"ERROR: No pack manifests found in {packs_dir}", file=sys.stderr)
        return 2

    pack_reports = [validate_pack(p, extra_dirs, args.run_smoke) for p in pack_files]
    total_subsystems = sum(r["subsystem_count"] for r in pack_reports)
    total_ready = sum(r["ready_subsystems"] for r in pack_reports)
    total_actions = sum(r["total_actions"] for r in pack_reports)
    total_writes = sum(r["write_actions"] for r in pack_reports)
    all_errors = [e for r in pack_reports for e in r["schema_errors"]]
    missing_counts: dict[str, int] = {}
    for r in pack_reports:
        for s in r["subsystems"]:
            for m in s["missing_dependencies"]:
                missing_counts[m] = missing_counts.get(m, 0) + 1

    report = {
        "host_os": platform.system(),
        "host_arch": platform.machine(),
        "packs_verified": len(pack_reports),
        "total_subsystems": total_subsystems,
        "ready_subsystems": total_ready,
        "total_actions": total_actions,
        "write_capable_actions": total_writes,
        "schema_error_count": len(all_errors),
        "missing_binaries": dict(sorted(missing_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "packs": pack_reports,
    }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"ZeroPhoenix Pack Audit ({report['host_os']} {report['host_arch']})")
    print(f"  Packs: {report['packs_verified']} | Subsystems: {total_subsystems} ({total_ready} ready on this Mac)")
    print(f"  Actions: {total_actions} ({total_writes} write/modify capable) | Schema errors: {len(all_errors)}")
    for r in pack_reports:
        print(
            f"  - {r['title']}: {r['subsystem_count']} subsystems "
            f"({r['ready_subsystems']} ready), {r['total_actions']} actions "
            f"({r['write_actions']} write)"
        )
    if missing_counts:
        top_missing = ", ".join(f"{k}({v})" for k, v in list(report["missing_binaries"].items())[:15])
        print(f"  Missing standalone binaries: {top_missing}")

    if all_errors:
        print("\nSCHEMA ERRORS:", file=sys.stderr)
        for err in all_errors:
            print(f"  * {err}", file=sys.stderr)
        if args.strict_schema:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
