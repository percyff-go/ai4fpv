"""Yosys / yosys-slang frontend helpers, COI/latch analyzer, and semantic-divergence linter."""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

from .config import DEFAULT_CONFIG, FPVConfig, to_posix_path
from .models_catalog import resolve_models_for_modules
from .runner import cleanup_workdir, create_isolated_workdir, run_command


def choose_frontend(frontend: str, config: FPVConfig = DEFAULT_CONFIG) -> str:
    """Resolve 'auto' frontend to 'slang' when available, otherwise 'yosys_sv'."""
    if frontend == "auto":
        return "slang" if config.has_slang_plugin() else "yosys_sv"
    if frontend not in ("slang", "yosys_sv"):
        raise ValueError(f"Unsupported frontend: {frontend}. Expected 'auto', 'slang', or 'yosys_sv'.")
    if frontend == "slang" and not config.has_slang_plugin():
        raise RuntimeError("Requested 'slang' frontend, but slang plugin was not found in OSS CAD Suite.")
    return frontend


AUX_DATA_EXTS = {".mem", ".hex", ".dat", ".bin", ".mif", ".txt", ".rom", ".coe"}


def is_aux_data_file(path: str | Path) -> bool:
    return Path(path).suffix.lower() in AUX_DATA_EXTS


def build_read_commands(
    files: Sequence[str | Path],
    *,
    top: Optional[str] = None,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    formal: bool = True,
    use_basenames: bool = False,
    overwrite: bool = False,
    config: FPVConfig = DEFAULT_CONFIG,
) -> tuple[str, list[str]]:
    """
    Build Yosys read commands for either yosys-slang or built-in read_verilog -sv.
    Automatically skips non-HDL auxiliary data files (.mem/.hex/.dat) from the parser command.
    Returns (resolved_frontend, list_of_yosys_lines).
    """
    resolved = choose_frontend(frontend, config=config)
    defs = list(defines or [])
    incs = list(include_dirs or [])
    hdl_files = [f for f in files if not is_aux_data_file(f)]
    file_args = [Path(f).name if use_basenames else to_posix_path(f) for f in hdl_files]

    lines: list[str] = []
    if resolved == "slang":
        lines.append("plugin -i slang")
        parts = ["read_slang", "--keep-hierarchy"]
        if formal:
            parts.append("-DFORMAL")
        for d in defs:
            parts.append(f"-D{d}")
        for inc in incs:
            parts.append(f"-I{to_posix_path(inc)}")
        if top:
            parts.extend(["--top", top])
        if params:
            for k, v in params.items():
                if isinstance(v, str) and not v.isdigit():
                    parts.append(f'-G {k}="{v}"')
                else:
                    parts.append(f"-G {k}={v}")
        parts.extend(file_args)
        lines.append(" ".join(parts))
    else:
        inc_flags = " ".join(f"-I{to_posix_path(inc)}" for inc in incs)
        formal_flag = "-formal " if formal else ""
        if overwrite:
            def_flags = " ".join(f"-D{d}" for d in defs)
            cmd = f"read_verilog -overwrite {formal_flag}-sv {def_flags} {inc_flags} {' '.join(file_args)}".strip()
            lines.append(re.sub(r"\s+", " ", cmd))
        else:
            for d in defs:
                lines.append(f"read -define {d}")
            cmd = f"read {formal_flag}-sv {inc_flags} {' '.join(file_args)}".strip()
            lines.append(re.sub(r"\s+", " ", cmd))
        if params and top:
            for k, v in params.items():
                if isinstance(v, str) and not v.isdigit():
                    lines.append(f'chparam -set {k} "{v}" {top}')
                else:
                    lines.append(f"chparam -set {k} {v} {top}")
    return resolved, lines


def build_probe_keep_commands(
    top: str,
    *,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
) -> list[str]:
    """
    Commands to run BEFORE `prep` so harness probe wires survive it.

    A probe wire that no assertion reads yet (or that an optimisation makes unused) is removed
    by `prep`'s `opt_clean`, and the later `connect -set <probe> <internal>` then dies with
    "Failed to parse set lhs expression". Marking the wires `keep` up front avoids requiring
    a hand-written `(* keep *)` in the harness.
    """
    names: list[str] = []
    for mapping in (probes, post_mem_probes):
        for harness_sig in (mapping or {}):
            base = harness_sig.split("[")[0].strip()
            if base and base not in names:
                names.append(base)
    if not names:
        return []
    return [f"hierarchy -top {top}", "setattr -set keep 1 " + " ".join(f"{top}/w:{n}" for n in names)]


def build_probe_and_cutpoint_commands(
    top: str,
    *,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
) -> tuple[list[str], list[str]]:
    """
    Generate declarative Yosys rename+connect commands for internal probes and cutpoints.
    Returns (pre_memory_map_lines, post_memory_map_lines).
    """
    pre: list[str] = []
    post: list[str] = []

    def _emit_probes(mapping: dict[str, str], target_list: list[str], prefix: str) -> None:
        if not mapping:
            return
        target_list.append(f"cd {top}")
        for idx, (harness_sig, internal_sig) in enumerate(mapping.items()):
            # Signals containing brackets (e.g. dut.s_v[1] or dut.u_q.mem[0]) need rename before connect
            if "[" in internal_sig or "]" in internal_sig or "$" in internal_sig:
                alias = f"zz_{prefix}_{idx}"
                target_list.append(f"rename {internal_sig} {alias}")
                target_list.append(f"connect -set {harness_sig} {alias}")
            else:
                target_list.append(f"connect -set {harness_sig} {internal_sig}")
        target_list.append("cd ..")

    if probes:
        _emit_probes(probes, pre, "probe")
    if cutpoints:
        cp_args = " ".join(cutpoints)
        pre.append(f"cutpoint {cp_args}")
    if post_mem_probes:
        _emit_probes(post_mem_probes, post, "mprobe")

    return pre, post


def lint_semantic_divergence(files: Sequence[str | Path]) -> list[dict[str, Any]]:
    """
    Static lint for known Yosys vs Questa vs Synplify silent semantic-divergence hazards
    (distilled from bugs found in production designs).
    """
    hazards: list[dict[str, Any]] = []
    rules = [
        (
            "x_assignment",
            "warning",
            re.compile(r"(?:['\d]\s*['][bBhHdD][0-9a-fA-F_]*[xX?]|(?<![\w])'[xXzZ]\b)"),
            "Explicit X/don't-care literal detected; Yosys, Questa, and Synplify can diverge silently on X propagation.",
        ),
        (
            "unique_priority_case",
            "warning",
            re.compile(r"\b(unique|unique0|priority)\s+(case|casez|casex|if)\b"),
            "unique/priority qualifier can be interpreted differently by synthesis vs formal unless paired with assertions.",
        ),
        (
            "indexed_part_select_arith",
            "high",
            re.compile(r"\[\s*[^\]\n]*[-+][^\]\n]*(\+:|-:)"),
            "Arithmetic offset inside indexed part-select (+:/-:); beware signed/unsigned mixing (known Synplify pruning hazard).",
        ),
        (
            "package_function",
            "info",
            re.compile(r"^\s*package\s+\w+"),
            "SystemVerilog package detected; verify Synplify equivalence for package functions (prefer plain modules or SEC).",
        ),
    ]

    for fp in files:
        path = Path(fp)
        if not path.exists() or is_aux_data_file(path):
            continue
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Strip /* ... */ block comments while preserving newline count for accurate line numbers
        no_block = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), raw_text, flags=re.DOTALL)
        lines = no_block.splitlines()
        for lineno, line in enumerate(lines, 1):
            stripped = re.sub(r"//.*$", "", line)
            if not stripped.strip():
                continue
            for rule_id, severity, pat, msg in rules:
                if pat.search(stripped):
                    hazards.append(
                        {
                            "rule": rule_id,
                            "severity": severity,
                            "file": str(path),
                            "line": lineno,
                            "snippet": stripped.strip()[:120],
                            "message": msg,
                        }
                    )
                    if len(hazards) >= 60:
                        return hazards
    return hazards


def _parse_rtlil_formal_and_ffs(json_netlist: dict[str, Any], top: str) -> dict[str, Any]:
    """Extract flip-flop leaderboard, formal checks, and blackbox cells from Yosys JSON."""
    modules = json_netlist.get("modules", {})
    top_mod = modules.get(top) or (next(iter(modules.values())) if modules else {})
    cells = top_mod.get("cells", {})

    ff_by_prefix: Counter[str] = Counter()
    mem_bits_by_prefix: Counter[str] = Counter()
    total_ff_bits = 0
    total_mem_bits = 0
    inferred_latches: list[dict[str, Any]] = []
    asserts: list[dict[str, Any]] = []
    assumes: list[dict[str, Any]] = []
    covers: list[dict[str, Any]] = []
    blackboxes: Counter[str] = Counter()

    for cname, cell in cells.items():
        ctype = cell.get("type", "")
        attrs = cell.get("attributes", {})
        src = attrs.get("src", "")
        params = cell.get("parameters", {})

        if ctype in ("$assert", "$assume", "$cover"):
            entry = {"cell": cname, "src": src}
            if ctype == "$assert":
                asserts.append(entry)
            elif ctype == "$assume":
                assumes.append(entry)
            else:
                covers.append(entry)
            continue

        # Yosys 0.70+ unified formal cell emitted by read_slang / read_verilog
        if ctype == "$check":
            flavor = str(params.get("FLAVOR", "")).strip().lower()
            entry = {"cell": cname, "src": src}
            if flavor == "assert":
                asserts.append(entry)
            elif flavor == "assume":
                assumes.append(entry)
            elif flavor == "cover":
                covers.append(entry)
            continue

        # Detect inferred latches ($dlatch / $adlatch / $dlatchsr)
        if any(tok in ctype for tok in ("$dlatch", "$adlatch", "$_DLATCH")):
            inferred_latches.append({"cell": cname, "type": ctype, "src": src})
            continue

        # Classify flops / registers
        if any(tok in ctype for tok in ("$dff", "$sdff", "$adff", "$dffe", "$sdffe", "$adffe", "$aldff", "$_DFF", "$_SDFF", "$ff")):
            width_val = params.get("WIDTH", 1)
            if isinstance(width_val, str):
                try:
                    width = int(width_val, 2) if set(width_val) <= {"0", "1"} else int(width_val, 0)
                except ValueError:
                    width = 1
            else:
                width = int(width_val)
            total_ff_bits += width
            # Extract hierarchical prefix from Q net or cell name
            q_bits = cell.get("connections", {}).get("Q", [])
            prefix = _extract_hier_prefix(cname, top_mod, q_bits)
            ff_by_prefix[prefix] += width
            continue

        # Classify memories (before memory_map)
        if ctype.startswith("$mem"):
            try:
                w = _parse_yosys_int(params.get("WIDTH", 1))
                s = _parse_yosys_int(params.get("SIZE", 1))
                bits = w * s
            except ValueError:
                bits = 0
            total_mem_bits += bits
            prefix = _extract_hier_prefix(cname, top_mod, [])
            mem_bits_by_prefix[prefix] += bits
            continue

        # Non-internal cells are unresolved modules / blackboxes
        if not ctype.startswith("$"):
            blackboxes[ctype] += 1

    return {
        "total_ff_bits": total_ff_bits,
        "total_mem_bits": total_mem_bits,
        "inferred_latch_count": len(inferred_latches),
        "inferred_latches": inferred_latches[:20],
        "top_ff_contributors": [
            {"scope": k, "ff_bits": v} for k, v in ff_by_prefix.most_common(20)
        ],
        "top_mem_contributors": [
            {"scope": k, "mem_bits": v} for k, v in mem_bits_by_prefix.most_common(15)
        ],
        "formal_checks": {
            "assert_count": len(asserts),
            "assume_count": len(assumes),
            "cover_count": len(covers),
            "asserts": asserts[:50],
            "assumes": assumes[:30],
            "covers": covers[:30],
        },
        "blackbox_modules": dict(blackboxes),
    }


def _parse_yosys_int(val: Any) -> int:
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if s and set(s) <= {"0", "1"} and len(s) >= 8:
        return int(s, 2)
    return int(s, 0)


def _extract_hier_prefix(cell_name: str, mod_dict: dict[str, Any], q_bits: list[Any]) -> str:
    # Try to find a meaningful net name owning q_bits[0]
    if q_bits:
        bit0 = q_bits[0]
        for net_name, net_info in mod_dict.get("netnames", {}).items():
            if net_name.startswith("$"):
                continue
            if bit0 in net_info.get("bits", []):
                parts = net_name.split(".")
                return ".".join(parts[:2]) if len(parts) > 2 else parts[0]
    cleaned = cell_name.lstrip("\\")
    if "." in cleaned:
        parts = cleaned.split(".")
        return ".".join(parts[:2])
    return "(top)"


def analyze_design(
    files: Sequence[str | Path],
    top: str,
    *,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[Sequence[str | Path]] = None,
    timeout_sec: int = 120,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Elaborate design with Yosys/Slang and produce COI/FF diagnostics, formal check inventory,
    stand-in model suggestions for blackboxed modules, and static semantic-divergence warnings.

    `aux_files` (and any .mem/.hex/.dat entries in `files`) are copied into the isolated
    working directory so `$readmemh("name.mem")` resolves the same way it does in
    `run_sby` / `prove_per_property`.
    """
    workdir = create_isolated_workdir("ai4fpv_analyze_")
    try:
        staged_aux: dict[str, Path] = {}
        for f in [*(aux_files or []), *(x for x in files if is_aux_data_file(x))]:
            fp = Path(f).resolve()
            if not fp.is_file():
                raise FileNotFoundError(f"Auxiliary data file not found: {fp}")
            if staged_aux.get(fp.name, fp) != fp:
                raise ValueError(
                    f"Duplicate basename '{fp.name}' from different paths: '{staged_aux[fp.name]}' and '{fp}'."
                )
            if fp.name not in staged_aux:
                shutil.copy2(fp, workdir / fp.name)
                staged_aux[fp.name] = fp

        resolved_fe, read_lines = build_read_commands(
            files,
            top=top,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            formal=True,
            config=config,
        )
        json_out = workdir / "design.json"
        ys_lines = list(read_lines) + [
            f"hierarchy -check -top {top}" if resolved_fe == "yosys_sv" else f"hierarchy -top {top}",
            "proc",
            "flatten",
            "opt_clean",
            f"write_json {to_posix_path(json_out)}",
        ]
        ys_path = workdir / "analyze.ys"
        ys_path.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")

        res = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(ys_path)],
            cwd=workdir,
            timeout_sec=timeout_sec,
            config=config,
        )

        # Extract missing module hints if elaboration failed on blackboxes
        # Yosys' native frontend prints RTLIL names with a leading backslash; strip it so the names
        # match across frontends and against the model catalogue.
        missing_mods = sorted(
            {
                m.lstrip("\\")
                for m in (
                    re.findall(r"Module `([^']+)' referenced in module", res.combined_output)
                    + re.findall(r"unknown module '([^']+)'", res.combined_output)
                )
            }
        )

        hazards = lint_semantic_divergence(files)

        if res.returncode != 0 or not json_out.exists():
            model_suggestions = [str(p) for p in resolve_models_for_modules(missing_mods, config=config)]
            return {
                "ok": False,
                "frontend": resolved_fe,
                "elapsed_sec": res.elapsed_sec,
                "timed_out": res.timed_out,
                "missing_modules": missing_mods,
                "suggested_models": model_suggestions,
                "semantic_hazards": hazards,
                "error": res.combined_output[-4000:],
            }

        data = json.loads(json_out.read_text(encoding="utf-8"))
        parsed = _parse_rtlil_formal_and_ffs(data, top)
        bb_mods = list(parsed["blackbox_modules"].keys())
        model_suggestions = [str(p) for p in resolve_models_for_modules(bb_mods, config=config)]

        # Actionable solver recommendations based on state size
        total_state = parsed["total_ff_bits"] + parsed["total_mem_bits"]
        advice: list[str] = []
        if total_state > 1500:
            advice.append(
                f"High state space ({parsed['total_ff_bits']} FF bits + {parsed['total_mem_bits']} mem bits). "
                "Prefer parameter reduction (shrink FIFO depth/width without changing structure), data-path cutpoints, "
                "or per-property ABC PDR (fv_prove_per_property)."
            )
        elif total_state > 300:
            advice.append(
                f"Moderate state space ({total_state} state bits). Run cover first, then fv_prove_per_property "
                "before attempting monolithic prove."
            )
        else:
            advice.append(
                f"Compact state space ({total_state} state bits). Direct ABC PDR or smtbmc k-induction should converge quickly."
            )
        if parsed["inferred_latch_count"] > 0:
            hazards.append(
                {
                    "rule": "inferred_latch",
                    "severity": "high",
                    "file": str(Path(files[0])) if files else top,
                    "line": 0,
                    "snippet": f"{parsed['inferred_latch_count']} latch cell(s)",
                    "message": (
                        f"Yosys elaboration inferred {parsed['inferred_latch_count']} latch cell(s) "
                        "(e.g., incomplete always_comb / combinational if/case)."
                    ),
                }
            )
        if parsed["formal_checks"]["assert_count"] > 0 and parsed["formal_checks"]["cover_count"] == 0:
            advice.append("No cover statements detected! Add cover/reach checks to guard against vacuous passes.")
        if bb_mods:
            advice.append(
                f"Unresolved/blackbox modules found: {bb_mods}. Attach formal models or write port-level assumptions verified in simulation."
            )

        return {
            "ok": True,
            "frontend": resolved_fe,
            "top": top,
            "elapsed_sec": res.elapsed_sec,
            **parsed,
            "suggested_models": model_suggestions,
            "semantic_hazards": hazards,
            "recommendations": advice,
        }
    finally:
        cleanup_workdir(workdir)


def export_yosys_netlist(
    files: Sequence[str | Path],
    top: str,
    output_path: str | Path,
    *,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    splitnets: bool = False,
    formal: bool = False,
    timeout_sec: int = 180,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Export Yosys-elaborated Verilog netlist for QuestaSim semantic-bridging simulation
    (verifies Yosys interprets the RTL identically to Questa). Optional splitnets avoids
    bit-wise vector assignment bugs in downstream tools like EBMC.
    """
    workdir = create_isolated_workdir("ai4fpv_export_")
    out_file = Path(output_path).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        resolved_fe, read_lines = build_read_commands(
            files,
            top=top,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            formal=formal,
            config=config,
        )
        ys_lines = list(read_lines) + [
            f"hierarchy -check -top {top}" if resolved_fe == "yosys_sv" else f"hierarchy -top {top}",
            "proc",
            "flatten",
            "opt_clean",
            "memory_map",
            "opt -fast",
        ]
        if splitnets:
            ys_lines.append("splitnets -ports")
        ys_lines.append(f"write_verilog -noattr {to_posix_path(out_file)}")

        ys_path = workdir / "export.ys"
        ys_path.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")
        res = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(ys_path)],
            cwd=workdir,
            timeout_sec=timeout_sec,
            config=config,
        )
        return {
            "ok": res.returncode == 0 and out_file.exists(),
            "frontend": resolved_fe,
            "output_path": str(out_file),
            "splitnets": splitnets,
            "elapsed_sec": res.elapsed_sec,
            "error": "" if res.returncode == 0 else res.combined_output[-3000:],
        }
    finally:
        cleanup_workdir(workdir)
