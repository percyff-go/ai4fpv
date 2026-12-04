"""One-click installer/uninstaller for registering AI4FPV MCP Server and rtl-fpv-workflow Skill."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from .config import PACKAGE_ROOT

SKILL_NAME = "rtl-fpv-workflow"
MCP_SERVER_KEY = "fpv-mcp"
_REPO_SKILL_DIR = PACKAGE_ROOT / "skills" / SKILL_NAME
_WHEEL_SKILL_DIR = Path(__file__).resolve().parent / "_skill_data"
SOURCE_SKILL_DIR = _REPO_SKILL_DIR if _REPO_SKILL_DIR.exists() else _WHEEL_SKILL_DIR


def resolve_target_paths(
    target: str,
    *,
    project_dir: Optional[str] = None,
    skill_dir: Optional[str] = None,
    mcp_config: Optional[str] = None,
) -> tuple[Path, Path]:
    home = Path.home()
    if target == "copilot":
        default_skill = home / ".copilot" / "skills" / SKILL_NAME
        default_mcp = home / ".copilot" / "mcp-config.json"
    elif target == "claude":
        default_skill = home / ".claude" / "skills" / SKILL_NAME
        default_mcp = home / ".claude.json"
    elif target == "project":
        if not project_dir:
            raise ValueError("--project-dir is required when --target=project")
        proj = Path(project_dir).resolve()
        default_skill = proj / ".github" / "skills" / SKILL_NAME
        default_mcp = proj / ".mcp.json"
    elif target == "custom":
        if not skill_dir and not mcp_config:
            raise ValueError("Provide --skill-dir and/or --mcp-config when --target=custom")
        default_skill = Path(skill_dir).resolve() if skill_dir else (home / ".copilot" / "skills" / SKILL_NAME)
        default_mcp = Path(mcp_config).resolve() if mcp_config else (home / ".copilot" / "mcp-config.json")
    else:
        raise ValueError(f"Unsupported target: {target}")

    final_skill = Path(skill_dir).resolve() if skill_dir else default_skill
    final_mcp = Path(mcp_config).resolve() if mcp_config else default_mcp
    return final_skill, final_mcp


def build_mcp_server_entry(
    python_exe: Optional[str] = None,
    *,
    target: str = "copilot",
    oss_cad_dir: Optional[str] = None,
) -> dict[str, Any]:
    py = python_exe or sys.executable
    env = {"PYTHONPATH": str(PACKAGE_ROOT)}
    if oss_cad_dir:
        # Written only when given explicitly: without it the server finds the suite itself
        # (PATH, conventional folders) and follows upgrades instead of being pinned to one path.
        env["FPV_OSS_CAD_DIR"] = str(Path(oss_cad_dir).resolve())
    if target == "copilot":
        return {"type": "local", "command": py, "args": ["-m", "fpv_mcp.server"], "env": env, "tools": ["*"]}
    return {"type": "stdio", "command": py, "args": ["-m", "fpv_mcp.server"], "env": env}


def check_python_dependencies(python_exe: Optional[str] = None) -> dict[str, Any]:
    """Can the Python that will run the server import what the server needs?"""
    py = python_exe or sys.executable
    code = (
        "import importlib.metadata as m, json\n"
        "out = {}\n"
        "for p in ('mcp', 'anyio', 'pydantic'):\n"
        "    try: out[p] = m.version(p)\n"
        "    except Exception: out[p] = None\n"
        "print(json.dumps(out))\n"
    )
    try:
        proc = subprocess.run([py, "-c", code], capture_output=True, text=True, timeout=60)
        versions = json.loads(proc.stdout.strip().splitlines()[-1])
    except Exception as exc:
        return {"ok": False, "python": py, "error": f"could not run {py}: {exc}"}
    missing = [p for p, v in versions.items() if v is None]
    too_old = []
    for pkg, minimum in (("mcp", (2, 1)), ("anyio", (4, 1))):
        v = versions.get(pkg)
        if v and tuple(int(x) for x in v.split(".")[:2] if x.isdigit()) < minimum:
            too_old.append(f"{pkg} {v} (need >= {'.'.join(map(str, minimum))})")
    result: dict[str, Any] = {"ok": not missing and not too_old, "python": py, "versions": versions}
    if missing or too_old:
        result["problem"] = "; ".join(
            ([f"not installed: {missing}"] if missing else []) + ([f"too old: {too_old}"] if too_old else [])
        )
        result["fix"] = f'"{py}" -m pip install -e "{PACKAGE_ROOT}"   (or re-run this installer with --install-editable)'
    return result


def _is_junction_or_symlink(p: Path) -> bool:
    if p.is_symlink():
        return True
    if os.name == "nt" and p.exists():
        try:
            st = os.lstat(p)
            # FILE_ATTRIBUTE_REPARSE_POINT = 0x400
            return bool(getattr(st, "st_file_attributes", 0) & 0x400)
        except OSError:
            return False
    return False


def _remove_path_safely(p: Path) -> None:
    if not p.exists() and not p.is_symlink():
        return
    if _is_junction_or_symlink(p):
        if os.name == "nt" and p.is_dir():
            os.rmdir(p)
        else:
            p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)
    else:
        p.unlink()


def install_skill(dest_skill_dir: Path, *, link_mode: str = "auto", dry_run: bool = False) -> dict[str, Any]:
    if not SOURCE_SKILL_DIR.exists():
        raise FileNotFoundError(f"Source skill directory missing: {SOURCE_SKILL_DIR}")

    action: dict[str, Any] = {
        "source": str(SOURCE_SKILL_DIR),
        "destination": str(dest_skill_dir),
        "mode": link_mode,
        "dry_run": dry_run,
    }
    if dry_run:
        action["status"] = "planned"
        return action

    dest_skill_dir.parent.mkdir(parents=True, exist_ok=True)
    if dest_skill_dir.exists() or dest_skill_dir.is_symlink():
        _remove_path_safely(dest_skill_dir)

    used_mode = link_mode
    if link_mode in ("auto", "junction") and os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(dest_skill_dir), str(SOURCE_SKILL_DIR)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            used_mode = "junction"
        elif link_mode == "junction":
            raise RuntimeError(f"mklink /J failed: {proc.stdout} {proc.stderr}")
        else:
            shutil.copytree(SOURCE_SKILL_DIR, dest_skill_dir)
            used_mode = "copy"
    elif link_mode == "auto":
        try:
            os.symlink(SOURCE_SKILL_DIR, dest_skill_dir, target_is_directory=True)
            used_mode = "symlink"
        except OSError:
            shutil.copytree(SOURCE_SKILL_DIR, dest_skill_dir)
            used_mode = "copy"
    else:
        shutil.copytree(SOURCE_SKILL_DIR, dest_skill_dir)
        used_mode = "copy"

    action["mode"] = used_mode
    action["status"] = "installed"
    return action


def merge_mcp_config(
    mcp_config_path: Path,
    *,
    python_exe: Optional[str] = None,
    target: str = "copilot",
    dry_run: bool = False,
    oss_cad_dir: Optional[str] = None,
) -> dict[str, Any]:
    existing: dict[str, Any] = {}
    if mcp_config_path.exists():
        raw = mcp_config_path.read_text(encoding="utf-8").strip()
        if raw:
            existing = json.loads(raw)
            if not isinstance(existing, dict):
                raise ValueError(f"Expected JSON object in {mcp_config_path}, got {type(existing).__name__}")

    servers = existing.get("mcpServers")
    if servers is None:
        servers = {}
        existing["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise ValueError(f"'mcpServers' in {mcp_config_path} is not a JSON object")

    entry = build_mcp_server_entry(python_exe=python_exe, target=target, oss_cad_dir=oss_cad_dir)
    servers[MCP_SERVER_KEY] = entry

    result = {
        "mcp_config": str(mcp_config_path),
        "server_key": MCP_SERVER_KEY,
        "entry": entry,
        "dry_run": dry_run,
        "status": "planned" if dry_run else "updated",
    }
    if not dry_run:
        mcp_config_path.parent.mkdir(parents=True, exist_ok=True)
        mcp_config_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return result


def uninstall_all(
    dest_skill_dir: Path,
    mcp_config_path: Path,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    removed_skill = False
    removed_mcp = False

    if dest_skill_dir.exists() or dest_skill_dir.is_symlink():
        removed_skill = True
        if not dry_run:
            _remove_path_safely(dest_skill_dir)

    if mcp_config_path.exists():
        raw = mcp_config_path.read_text(encoding="utf-8").strip()
        if raw:
            data = json.loads(raw)
            servers = data.get("mcpServers") if isinstance(data, dict) else None
            if isinstance(servers, dict) and MCP_SERVER_KEY in servers:
                removed_mcp = True
                if not dry_run:
                    del servers[MCP_SERVER_KEY]
                    mcp_config_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return {
        "dry_run": dry_run,
        "skill_dir": str(dest_skill_dir),
        "removed_skill": removed_skill,
        "mcp_config": str(mcp_config_path),
        "removed_mcp_entry": removed_mcp,
    }


def verify_installation(python_exe: Optional[str] = None, oss_cad_dir: Optional[str] = None) -> dict[str, Any]:
    """
    Check Python dependencies, then start the server exactly as the MCP entry will and ask it
    over stdio for its tool list and its own view of the toolchain (no SSH).
    """
    py = python_exe or sys.executable
    deps = check_python_dependencies(py)
    if not deps["ok"]:
        return {"ok": False, "stage": "python_dependencies", **deps}

    server_env = {**os.environ, "PYTHONPATH": str(PACKAGE_ROOT)}
    if oss_cad_dir:
        server_env["FPV_OSS_CAD_DIR"] = str(Path(oss_cad_dir).resolve())
    proc = subprocess.Popen(
        [py, "-m", "fpv_mcp.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=server_env,
    )
    env: dict[str, Any] = {}
    tool_count = 0
    handshake_ok = False
    handshake_err = ""
    try:
        assert proc.stdin and proc.stdout
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "ai4fpv-installer", "version": "1.0"},
                    },
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        r1 = json.loads(proc.stdout.readline())
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
        proc.stdin.flush()
        r2 = json.loads(proc.stdout.readline())
        tools = r2.get("result", {}).get("tools", [])
        tool_count = len(tools)
        handshake_ok = ("result" in r1) and (tool_count >= 13)
        # Ask the server itself, so the answer reflects the environment it really runs in.
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "fv_env_check", "arguments": {}}}) + "\n"
        )
        proc.stdin.flush()
        r3 = json.loads(proc.stdout.readline()).get("result", {})
        env = r3.get("structuredContent") or json.loads(
            "".join(c.get("text", "") for c in r3.get("content", [])) or "{}"
        )
    except Exception as exc:  # pragma: no cover
        handshake_err = f"{type(exc).__name__}: {exc}"
    finally:
        proc.terminate()
        try:
            _out, err_text = proc.communicate(timeout=5)
        except Exception:
            proc.kill()
            err_text = ""
        if handshake_err and err_text:
            handshake_err += " | server stderr: " + err_text.strip()[-400:]

    return {
        "ok": bool(env.get("ready")) and handshake_ok,
        "python": deps,
        "oss_cad_dir": env.get("oss_cad_dir"),
        "yosys_version": env.get("yosys_version"),
        "sby_version": env.get("sby_version"),
        "slang_plugin_available": env.get("slang_plugin_available"),
        "problems": env.get("problems", []),
        "mcp_handshake_ok": handshake_ok,
        "mcp_tool_count": tool_count,
        "mcp_handshake_error": handshake_err or None,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m fpv_mcp.installer",
        description="Install or uninstall AI4FPV MCP Server and rtl-fpv-workflow Skill.",
    )
    parser.add_argument(
        "--target",
        choices=("copilot", "claude", "project", "custom"),
        default="copilot",
        help="Target agent layout (default: copilot -> ~/.copilot/skills & ~/.copilot/mcp-config.json).",
    )
    parser.add_argument("--project-dir", help="Project root when --target=project.")
    parser.add_argument("--skill-dir", help="Override destination skill directory.")
    parser.add_argument("--mcp-config", help="Override destination MCP JSON config path.")
    parser.add_argument("--link-mode", choices=("auto", "junction", "copy"), default="auto")
    parser.add_argument("--python", dest="python_exe", help="Explicit python executable path for MCP command.")
    parser.add_argument("--install-editable", action="store_true",
                        help="Run `pip install -e <this folder>` first (installs the mcp / anyio / pydantic dependencies).")
    parser.add_argument("--oss-cad-dir",
                        help="OSS CAD Suite folder (the one containing bin\\yosys.exe). Written into the MCP entry as "
                             "FPV_OSS_CAD_DIR. Omit it if yosys is on PATH or the suite is under D:\\oss-cad, "
                             "C:\\oss-cad or C:\\oss-cad-suite.")
    parser.add_argument("--skip-skill", action="store_true", help="Do not install the skill directory.")
    parser.add_argument("--skip-mcp", action="store_true", help="Do not modify MCP JSON config.")
    parser.add_argument("--verify", action="store_true", help="Run local env & MCP stdio handshake verification.")
    parser.add_argument("--uninstall", action="store_true", help="Remove registered skill and fpv-mcp config entry.")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying disk.")
    args = parser.parse_args(argv)

    dest_skill, dest_mcp = resolve_target_paths(
        args.target,
        project_dir=args.project_dir,
        skill_dir=args.skill_dir,
        mcp_config=args.mcp_config,
    )

    summary: dict[str, Any] = {"target": args.target, "dry_run": args.dry_run}

    if args.uninstall:
        summary["uninstall"] = uninstall_all(dest_skill, dest_mcp, dry_run=args.dry_run)
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    if args.install_editable:
        py = args.python_exe or sys.executable
        if args.dry_run:
            summary["pip_install"] = {"status": "planned", "cmd": [py, "-m", "pip", "install", "-e", str(PACKAGE_ROOT)]}
        else:
            r = subprocess.run([py, "-m", "pip", "install", "-e", str(PACKAGE_ROOT)], capture_output=True, text=True)
            summary["pip_install"] = {"ok": r.returncode == 0, "returncode": r.returncode}
            if r.returncode != 0:
                summary["pip_install"]["error"] = (r.stdout + "\n" + r.stderr)[-1500:]
                print(json.dumps(summary, indent=2, ensure_ascii=False))
                return 1

    if not args.skip_skill:
        summary["skill"] = install_skill(dest_skill, link_mode=args.link_mode, dry_run=args.dry_run)

    if not args.skip_mcp:
        summary["mcp"] = merge_mcp_config(
            dest_mcp,
            python_exe=args.python_exe,
            target=args.target,
            dry_run=args.dry_run,
            oss_cad_dir=args.oss_cad_dir,
        )

    if not args.verify:
        deps = check_python_dependencies(args.python_exe)
        if not deps["ok"]:
            summary["python_dependencies"] = deps

    if args.verify:
        summary["verify"] = verify_installation(python_exe=args.python_exe, oss_cad_dir=args.oss_cad_dir)

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if args.verify and not summary["verify"]["ok"]:
        print("\nVERIFY FAILED - see \"verify\" above (python / problems / mcp_handshake_error).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
