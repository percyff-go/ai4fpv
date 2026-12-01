"""Environment and configuration discovery for AI4FPV MCP Server."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
MODELS_ROOT = PACKAGE_ROOT / "models"


OSS_CAD_SETUP_HINT = (
    "OSS CAD Suite was not found. Download a release from "
    "https://github.com/YosysHQ/oss-cad-suite-build/releases, unpack it, and point AI4FPV at it in one of "
    "these ways: (1) re-run the installer with `--oss-cad-dir <dir containing bin\\yosys.exe>`, which writes "
    "FPV_OSS_CAD_DIR into the MCP server entry; (2) set the FPV_OSS_CAD_DIR environment variable yourself; "
    "(3) put the suite's `bin` directory on PATH. Then restart the MCP server."
)


def _has_yosys(root: Path) -> bool:
    return (root / "bin" / "yosys.exe").exists() or (root / "bin" / "yosys").exists()


def _suite_root_in(base: Path) -> Optional[Path]:
    """`base` itself, `base/oss-cad-suite`, or the newest dated bundle below `base`."""
    for cand in (base, base / "oss-cad-suite"):
        if _has_yosys(cand):
            return cand
    if base.is_dir():
        for child in sorted((c for c in base.iterdir() if c.is_dir()), reverse=True):
            for cand in (child / "oss-cad-suite", child):
                if _has_yosys(cand):
                    return cand
    return None


def _discover_oss_cad() -> Optional[Path]:
    """
    Locate the OSS CAD Suite: FPV_OSS_CAD_DIR, then `yosys` on PATH, then conventional folders.

    An FPV_OSS_CAD_DIR that is set but does not contain the suite yields None on purpose: an
    explicit setting that is wrong must be reported, not silently replaced by another install.
    """
    env_dir = os.environ.get("FPV_OSS_CAD_DIR")
    if env_dir:
        return _suite_root_in(Path(env_dir))

    on_path = shutil.which("yosys")
    if on_path:
        root = Path(on_path).resolve().parent.parent
        if _has_yosys(root):
            return root

    for base in (Path(r"D:\oss-cad"), Path(r"C:\oss-cad"), Path(r"C:\oss-cad-suite"),
                 Path.home() / "oss-cad-suite", Path("/opt/oss-cad-suite")):
        found = _suite_root_in(base) if base.exists() else None
        if found:
            return found
    return None


@dataclass
class FPVConfig:
    oss_cad_dir: Optional[Path] = field(default_factory=_discover_oss_cad)
    ssh_host: str = field(default_factory=lambda: os.environ.get("FPV_SSH_HOST", "testhost"))
    remote_env_script: str = field(
        default_factory=lambda: os.environ.get("FPV_REMOTE_ENV", "~/fv-tools/env.sh")
    )
    remote_tmp_root: str = field(
        default_factory=lambda: os.environ.get("FPV_REMOTE_TMP", "/tmp/ai4fpv_jobs")
    )
    default_timeout_sec: int = int(os.environ.get("FPV_DEFAULT_TIMEOUT", "600"))
    max_local_workers: int = int(
        os.environ.get("FPV_MAX_WORKERS", str(max(1, min(4, (os.cpu_count() or 4) // 2))))
    )
    models_root: Path = MODELS_ROOT

    @property
    def bin_dir(self) -> Optional[Path]:
        return (self.oss_cad_dir / "bin") if self.oss_cad_dir else None

    @property
    def lib_dir(self) -> Optional[Path]:
        return (self.oss_cad_dir / "lib") if self.oss_cad_dir else None

    @property
    def plugins_dir(self) -> Optional[Path]:
        return (self.oss_cad_dir / "share" / "yosys" / "plugins") if self.oss_cad_dir else None

    def tool_path(self, name: str) -> str:
        if self.bin_dir:
            for suffix in (".exe", ".bat", ""):
                cand = self.bin_dir / f"{name}{suffix}"
                if cand.exists():
                    return str(cand)
        return name

    def has_tool(self, name: str) -> bool:
        if self.bin_dir:
            for suffix in (".exe", ".bat", ""):
                if (self.bin_dir / f"{name}{suffix}").exists():
                    return True
        return shutil.which(name) is not None

    def default_smt_solver(self) -> str:
        """Prefer bitwuzla; fall back to boolector if bitwuzla is unavailable locally."""
        if self.has_tool("bitwuzla"):
            return "bitwuzla"
        if self.has_tool("boolector"):
            return "boolector"
        return "bitwuzla"

    def resolve_smt_engine(self, engine: str) -> str:
        """Fall back from bitwuzla to boolector when bitwuzla is unavailable locally."""
        parts = engine.split()
        if len(parts) >= 2 and parts[0] == "smtbmc" and parts[1] == "bitwuzla":
            if not self.has_tool("bitwuzla") and self.has_tool("boolector"):
                parts[1] = "boolector"
                return " ".join(parts)
        return engine

    def has_slang_plugin(self) -> bool:
        if not self.plugins_dir:
            return False
        return (self.plugins_dir / "slang.so").exists() or (self.plugins_dir / "slang.dll").exists()

    def build_env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.bin_dir:
            extra = [str(self.bin_dir)]
            if self.lib_dir and self.lib_dir.exists():
                extra.append(str(self.lib_dir))
            env["PATH"] = os.pathsep.join(extra) + os.pathsep + env.get("PATH", "")
        return env


def to_posix_path(path: str | Path) -> str:
    """Convert a filesystem path to forward-slash form required inside Yosys/SBY scripts."""
    return str(Path(path).resolve()).replace("\\", "/")


DEFAULT_CONFIG = FPVConfig()
