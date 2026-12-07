"""Catalogue of the built-in formal models, read from `models/catalog.json`.

The models are an optional add-on: an edition of AI4FPV may ship without the `models/` folder.
Everything specific to a vendor (which modules a model stands in for, where the vendor's own
sources are usually installed, which netlist cells count as hard macros) therefore lives in that
JSON file next to the models, not in this code. Without the file the catalogue is simply empty.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from .config import DEFAULT_CONFIG, FPVConfig


@dataclass(frozen=True)
class ModelEntry:
    id: str
    category: str
    kind: str  # "module_model" (stands in for an IP module) | "sec_primitives" (netlist cell library)
    modules: tuple[str, ...]
    rel_path: str
    description: str
    recommended_for: str


# Neutral fallback used when no catalogue supplies a vendor-specific pattern.
_DEFAULT_HARD_MACRO_PATTERN = r"^(?:PLL|DLL|DSP|MULT|DDR|IDDR|ODDR|OSC|JTAG|SERDES|BRAM|RAMB)"


@lru_cache(maxsize=8)
def _load(models_root: str) -> dict[str, Any]:
    path = Path(models_root) / "catalog.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _entries(config: FPVConfig) -> list[ModelEntry]:
    out: list[ModelEntry] = []
    for raw in _load(str(config.models_root)).get("models", []):
        try:
            out.append(
                ModelEntry(
                    id=raw["id"], category=raw["category"], kind=raw.get("kind", "module_model"),
                    modules=tuple(raw.get("modules", ())), rel_path=raw["rel_path"],
                    description=raw.get("description", ""), recommended_for=raw.get("recommended_for", ""),
                )
            )
        except (KeyError, TypeError):
            continue  # a malformed entry must not take the server down
    return out


def vendor_library(config: FPVConfig = DEFAULT_CONFIG) -> Optional[dict[str, Optional[str]]]:
    """Where the vendor's own model sources are installed, if the catalogue describes how to find them."""
    spec = _load(str(config.models_root)).get("vendor_library")
    if not isinstance(spec, dict):
        return None
    found: Optional[Path] = None
    env_dir = os.environ.get(str(spec.get("env", ""))) if spec.get("env") else None
    sub = Path(str(spec.get("subdir", "")))
    if env_dir and Path(env_dir).exists():
        found = Path(env_dir)
    else:
        for root in (Path(r) for r in spec.get("roots", [])):
            if not root.exists():
                continue
            candidates = [root / sub] + [child / sub for child in sorted(root.iterdir(), reverse=True)]
            found = next((c for c in candidates if c.exists()), None)
            if found:
                break
    return {"label": spec.get("label"), "env": spec.get("env"), "dir": str(found) if found else None}


def synplify_info(config: FPVConfig = DEFAULT_CONFIG) -> dict[str, Any]:
    """Locate an installed Synplify Pro batch executable (`synpwrap` / `synbatch`) and default device, if any."""
    spec = _load(str(config.models_root)).get("synplify")
    spec_dict = spec if isinstance(spec, dict) else {}
    env_var = str(spec_dict.get("env") or "FPV_SYNPLIFY_BIN")
    default_device = (
        dict(spec_dict.get("default_device"))
        if isinstance(spec_dict.get("default_device"), dict)
        else {}
    )

    found: Optional[Path] = None
    source: Optional[str] = None
    env_bin = os.environ.get(env_var)
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            found = p
            source = env_var
    else:
        bin_rel = spec_dict.get("bin_rel")
        if bin_rel:
            sub = Path(str(bin_rel))
            for root in (Path(r) for r in spec_dict.get("roots", [])):
                if not root.exists():
                    continue
                candidates = [root / sub] + [
                    child / sub for child in sorted((c for c in root.iterdir() if c.is_dir()), reverse=True)
                ]
                hit = next((c for c in candidates if c.is_file()), None)
                if hit:
                    found = hit
                    source = "catalog"
                    break
        if found is None:
            for name in ("synpwrap", "synbatch"):
                w = shutil.which(name)
                if w:
                    found = Path(w)
                    source = "PATH"
                    break

    return {
        "available": found is not None,
        "bin": str(found) if found else None,
        "source": source,
        "env": env_var,
        "label": spec_dict.get("label") or "Synplify Pro",
        "default_device": default_device,
    }


def hard_macro_regex(config: FPVConfig = DEFAULT_CONFIG) -> "re.Pattern[str]":
    pattern = _load(str(config.models_root)).get("hard_macro_pattern") or _DEFAULT_HARD_MACRO_PATTERN
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return re.compile(_DEFAULT_HARD_MACRO_PATTERN, re.IGNORECASE)


def hard_macro_reference(config: FPVConfig = DEFAULT_CONFIG) -> str:
    return _load(str(config.models_root)).get("hard_macro_reference") or "the vendor's simulation library"


def builtin_sec_primitive_files(config: FPVConfig = DEFAULT_CONFIG) -> list[Path]:
    """Installed primitive libraries for netlist SEC (empty when this edition has none)."""
    files = [config.models_root / e.rel_path for e in _entries(config) if e.kind == "sec_primitives"]
    return [f for f in files if f.exists()]


def list_models(
    category: Optional[str] = None,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict:
    """Return the built-in models that are actually installed. Never lists a path that does not exist."""
    entries = _entries(config)
    items = []
    not_installed: list[str] = []
    for entry in entries:
        if category and entry.category != category:
            continue
        full_path = config.models_root / entry.rel_path
        if not full_path.exists():
            not_installed.append(entry.id)
            continue
        row = asdict(entry)
        row["path"] = str(full_path)
        row["exists"] = True
        items.append(row)

    data = _load(str(config.models_root))
    result: dict[str, Any] = {
        "count": len(items),
        "models": items,
        "categories": sorted({e.category for e in entries}),
        "vendor_library": vendor_library(config),
    }
    if items and data.get("hint"):
        result["hint"] = data["hint"]
    if not_installed:
        result["not_installed"] = not_installed
    if not items:
        result["note"] = (
            "This edition of AI4FPV has no built-in models installed. Write a behavioural model for a "
            "blackboxed module (see references/solver_escalation.md), and pass primitive models for "
            "netlist SEC through `extra_prim_files`."
        )
    return result


def resolve_models_for_modules(
    missing_modules: list[str],
    *,
    config: FPVConfig = DEFAULT_CONFIG,
) -> list[Path]:
    """Given undefined/blackbox module names, return the installed built-in models that stand in for them."""
    selected: list[Path] = []
    missing_set = set(missing_modules)
    for entry in _entries(config):
        if entry.kind != "module_model":
            continue
        if missing_set.intersection(entry.modules):
            p = config.models_root / entry.rel_path
            if p.exists() and p not in selected:
                selected.append(p)
    return selected
