"""Sequential Equivalence Checking (SEC) engines: RTL-vs-RTL and RTL-vs-Synplify(.vm)."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any, Optional, Sequence

from .config import DEFAULT_CONFIG, FPVConfig, to_posix_path
from .models_catalog import builtin_sec_primitive_files, hard_macro_reference, hard_macro_regex
from .runner import cleanup_workdir, create_isolated_workdir, retain_artifact_dir, run_command
from .yosys_utils import build_read_commands


def prep_synplify_vm(vm_text: str) -> tuple[str, int]:
    """
    Convert Synplify .vm netlist string attributes into Yosys-friendly numeric parameters:
      .INIT="0x1234"            -> .INIT=16'h1234
      .INIT("0x1234")           -> .INIT(16'h1234)
      .INITVAL_0F="0x0008..."   -> .INITVAL_0F=320'h0008... (any hex length -> 4*len bits)
      .INJECT0="YES" / "NO"     -> .INJECT0=1 / 0
    Returns (transformed_text, replacement_count).
    """
    total = 0

    def _hex_eq(m: re.Match[str]) -> str:
        nonlocal total
        total += 1
        param_name, hex_digits = m.group(1), m.group(2)
        bits = 4 * len(hex_digits)
        return f".{param_name}={bits}'h{hex_digits}"

    def _hex_paren(m: re.Match[str]) -> str:
        nonlocal total
        total += 1
        param_name, hex_digits = m.group(1), m.group(2)
        bits = 4 * len(hex_digits)
        return f".{param_name}({bits}'h{hex_digits})"

    def _sub(pat: str, repl: str, text: str) -> str:
        nonlocal total
        out, n = re.subn(pat, repl, text)
        total += n
        return out

    s = re.sub(r'\.(INIT\w*)\s*=\s*"0x([0-9A-Fa-f]+)"', _hex_eq, vm_text)
    s = re.sub(r'\.(INIT\w*)\s*\(\s*"0x([0-9A-Fa-f]+)"\s*\)', _hex_paren, s)
    s = _sub(r'\.(INJECT[01])\s*=\s*"YES"', r".\1=1", s)
    s = _sub(r'\.(INJECT[01])\s*\(\s*"YES"\s*\)', r".\1(1)", s)
    s = _sub(r'\.(INJECT[01])\s*=\s*"NO"', r".\1=0", s)
    s = _sub(r'\.(INJECT[01])\s*\(\s*"NO"\s*\)', r".\1(0)", s)
    return s, total


def _extract_defined_modules(files: Sequence[Path]) -> set[str]:
    mods: set[str] = set()
    pat = re.compile(r"^\s*module\s+(?:(\\\S+)|([A-Za-z_][A-Za-z0-9_$]*))", re.MULTILINE)
    for fp in files:
        if fp.exists():
            text = fp.read_text(encoding="utf-8", errors="replace")
            for m in pat.finditer(text):
                mods.add(m.group(1) or m.group(2))
    return mods


def audit_netlist_primitives(
    vm_file: str | Path,
    prim_files: Sequence[str | Path],
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Audit a Synplify .vm netlist against available primitive/stub behavioural libraries
    BEFORE launching SEC, so missing primitives (e.g., EBR/DSP) fail fast with exact names.
    Classifies missing primitives into complex hard macros (EBR/DSP/SerDes/PLL, where
    blackbox boundary alignment or officially-verified parameter-pinned models are required)
    vs other missing cells. Supports IEEE 1364 escaped identifiers (`\\escaped_name `).
    """
    vm_path = Path(vm_file).resolve()
    text = vm_path.read_text(encoding="utf-8", errors="replace")
    clean = re.sub(r"//.*", "", text)
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.DOTALL)

    defined_in_vm: set[str] = set()
    for m in re.finditer(r"\bmodule\s+(?:(\\\S+)|([A-Za-z_][A-Za-z0-9_$]*))", clean):
        defined_in_vm.add(m.group(1) or m.group(2))
    defined_in_libs = _extract_defined_modules([Path(p) for p in prim_files])

    keywords = {
        "module", "endmodule", "wire", "reg", "logic", "input", "output", "inout",
        "parameter", "localparam", "assign", "always", "initial", "if", "else", "for",
        "case", "endcase", "begin", "end", "generate", "endgenerate", "defparam",
        "function", "task", "genvar", "integer", "tri", "supply0", "supply1",
    }
    instantiated: set[str] = set()
    inst_pat = re.compile(
        r"^\s*(?:(\\\S+)|([A-Za-z_][A-Za-z0-9_$]*))\s+(?:#\s*\([^;]*?\)\s*)?(?:\\\S+|[A-Za-z_][A-Za-z0-9_$\[\]\.]*)\s*\(",
        re.MULTILINE,
    )
    for m in inst_pat.finditer(clean):
        mod_type = m.group(1) or m.group(2)
        if mod_type not in keywords:
            instantiated.add(mod_type)

    known = defined_in_vm | defined_in_libs
    missing = sorted(instantiated - known)
    covered = sorted(instantiated & defined_in_libs)
    # Which cell names count as hard macros is vendor knowledge: it comes from the model catalogue.
    hard_macro_re = hard_macro_regex(config)
    missing_hard_macros = [m for m in missing if hard_macro_re.match(m)]
    missing_other = [m for m in missing if m not in missing_hard_macros]

    recommendation: Optional[str] = None
    if missing_hard_macros:
        recommendation = (
            "Complex hard macros detected ("
            + ", ".join(missing_hard_macros)
            + "). For maximum soundness, do NOT use unverified generic models: either align gold & gate at the "
            "hard-macro/IP boundary using a shared verified stub (via `shared_stub_files`, which injects into "
            "BOTH gold & gate) or supply a gate-only parameter-pinned model differentially "
            f"tested against {hard_macro_reference(config)} (via `extra_prim_files`)."
        )

    return {
        "ok": len(missing) == 0,
        "vm_file": str(vm_path),
        "defined_modules_in_vm": sorted(defined_in_vm),
        "instantiated_primitives": sorted(instantiated - defined_in_vm),
        "covered_by_libs": covered,
        "missing_primitives": missing,
        "missing_hard_macros": missing_hard_macros,
        "missing_other": missing_other,
        "recommendation": recommendation,
    }


def run_sec_rtl(
    gold_files: Sequence[str | Path],
    gate_files: Sequence[str | Path],
    top_module: str,
    *,
    method: str = "auto",  # "auto" | "equiv" | "auto_dprove" | "miter_dprove"
    frontend: str = "auto",
    gate_frontend: Optional[str] = None,
    params: Optional[dict[str, Any]] = None,
    gate_params: Optional[dict[str, Any]] = ...,  # type: ignore[assignment]
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    ignore_ports: Optional[Sequence[str]] = None,
    miter_file: Optional[str | Path] = None,
    miter_top: Optional[str] = None,
    gold_module_name: Optional[str] = None,
    gate_module_name: Optional[str] = None,
    clock_signals: Optional[Sequence[str]] = None,
    reset_signal: Optional[str] = None,
    reset_signals: Optional[Sequence[str]] = None,
    reset_active_low: Optional[bool] = None,
    reset_cycles: int = 1,
    warmup_cycles: int = 0,
    valid_qualified_outputs: Optional[dict[str, Sequence[str]]] = None,
    gate_overwrite: bool = False,
    keep_traces: bool = True,
    seq_depth: int = 4,
    induct_steps: int = 10,
    timeout_sec: int = 300,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Run RTL-vs-RTL Sequential Equivalence Checking.
      - method='auto' (default): directly runs reset/warmup-aware miter + ABC `dprove`
        (supporting multi-clock / multi-reset / valid-qualified outputs, independent of internal
        signal naming, proving reachability-based sequential equivalence from reset/initial state).
      - method='equiv': explicit opt-in for Yosys equiv_make + equiv_simple + equiv_induct
        (structural k-inductive equivalence; best suited for structurally identical RTL with matching names).
      - method='auto_dprove': alias for direct reset/warmup-aware miter + ABC `dprove`.
      - method='miter_dprove': elaborates gold and gate separately (no module re-definition collisions),
        instantiates them inside user-supplied miter_file, folds assumes, and proves via ABC `dprove`.
    When `keep_traces=True` and verdict is `NOT_EQUIVALENT`, automatically replays a bounded
    `yosys-smtbmc` witness to emit a readable VCD trace for `fv_inspect_cex`.
    """
    eff_gate_frontend = gate_frontend or frontend
    eff_gate_params = params if gate_params is ... else gate_params

    workdir = create_isolated_workdir("ai4fpv_sec_rtl_")
    try:
        if method == "miter_dprove":
            if not miter_file or not miter_top:
                raise ValueError("method='miter_dprove' requires miter_file and miter_top.")
            return _run_miter_dprove(
                gold_files=gold_files,
                gate_files=gate_files,
                top_module=top_module,
                miter_file=miter_file,
                miter_top=miter_top,
                gold_module_name=gold_module_name,
                gate_module_name=gate_module_name,
                frontend=frontend,
                gate_frontend=eff_gate_frontend,
                params=params,
                gate_params=eff_gate_params,
                defines=defines,
                include_dirs=include_dirs,
                gate_overwrite=gate_overwrite,
                keep_traces=keep_traces,
                timeout_sec=timeout_sec,
                workdir=workdir,
                config=config,
            )

        if method not in ("auto", "equiv", "auto_dprove"):
            raise ValueError(
                f"Unsupported SEC method: {method}. Expected 'auto', 'equiv', 'auto_dprove', or 'miter_dprove'."
            )

        resolved_fe, gold_read = build_read_commands(
            gold_files,
            top=top_module,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            formal=False,
            config=config,
        )
        _, gate_read = build_read_commands(
            gate_files,
            top=top_module,
            frontend=eff_gate_frontend,
            defines=defines if eff_gate_frontend == frontend else None,
            include_dirs=include_dirs if eff_gate_frontend == frontend else None,
            params=eff_gate_params,
            formal=False,
            overwrite=gate_overwrite,
            config=config,
        )

        # Build gold & gate into separate RTLIL files to avoid module name collisions
        gold_il = workdir / "gold.il"
        gate_il = workdir / "gate.il"
        ys_gold = list(gold_read) + [
            f"hierarchy -top {top_module}",
            "rename -top gold",
            "proc",
            "flatten",
            "opt_clean",
            "memory_map",
            "opt -fast",
            "async2sync",
            f"write_rtlil {to_posix_path(gold_il)}",
        ]
        ys_gate = list(gate_read) + [
            f"hierarchy -top {top_module}",
            "rename -top gate",
            "proc",
            "flatten",
            "opt_clean",
            "memory_map",
            "opt -fast",
            "async2sync",
            f"write_rtlil {to_posix_path(gate_il)}",
        ]

        (workdir / "gold.ys").write_text("\n".join(ys_gold) + "\n", encoding="utf-8")
        (workdir / "gate.ys").write_text("\n".join(ys_gate) + "\n", encoding="utf-8")

        for stage, ys_name in (("elaborate_gold", "gold.ys"), ("elaborate_gate", "gate.ys")):
            r = run_command(
                [config.tool_path("yosys"), "-q", "-s", str(workdir / ys_name)],
                cwd=workdir,
                timeout_sec=min(timeout_sec, 180),
                config=config,
            )
            if r.returncode != 0:
                return {
                    "ok": False,
                    "verdict": "ERROR",
                    "stage": stage,
                    "frontend": resolved_fe,
                    "error": r.combined_output[-3000:],
                }

        del_cmds = [f"delete -port gold/w:{p}\ndelete -port gate/w:{p}" for p in (ignore_ports or [])]

        if method == "equiv":
            ys_equiv = [
                f"read_rtlil {to_posix_path(gold_il)}",
                f"read_rtlil {to_posix_path(gate_il)}",
                *del_cmds,
                "equiv_make gold gate equiv",
                "prep -flatten -top equiv",
                f"equiv_simple -seq {int(seq_depth)}",
                f"equiv_induct -seq {int(induct_steps)}",
                "equiv_status -assert",
            ]
            equiv_ys = workdir / "equiv.ys"
            equiv_ys.write_text("\n".join(ys_equiv) + "\n", encoding="utf-8")

            res = run_command(
                [config.tool_path("yosys"), "-s", str(equiv_ys)],
                cwd=workdir,
                timeout_sec=timeout_sec,
                config=config,
            )
            out = res.combined_output

            m_tot = re.search(r"Found (\d+) \$equiv cells in equiv:", out)
            m_ok = re.search(r"Of those cell types:\s*(\d+)\s+are proven", out)
            unproven_m = re.search(r"(\d+)\s+are unproven", out)
            total_pts = int(m_tot.group(1)) if m_tot else None
            proven_pts = int(m_ok.group(1)) if m_ok else None
            unproven_pts = int(unproven_m.group(1)) if unproven_m else (0 if res.returncode == 0 else None)

            if not res.timed_out and res.returncode == 0 and (unproven_pts == 0 or "Equivalence successfully proven!" in out):
                return {
                    "ok": True,
                    "verdict": "EQUIVALENT",
                    "method": "equiv",
                    "equivalence_semantics": "inductive_structural_equiv",
                    "frontend": resolved_fe,
                    "top_module": top_module,
                    "elapsed_sec": res.elapsed_sec,
                    "timed_out": False,
                    "total_equiv_points": total_pts,
                    "proven_points": proven_pts,
                    "unproven_points": 0,
                    "warnings": [
                        "Proved via Yosys equiv_induct (structural k-inductive equivalence after equal states; "
                        "does not verify power-on initial values on unreset flops. Use method='auto_dprove' if "
                        "power-on initial-state equivalence is required)."
                    ],
                    "generated_ys": "\n".join(ys_equiv) + "\n",
                    "log_tail": "\n".join(out.splitlines()[-30:]),
                }

            verdict = "TIMEOUT" if res.timed_out else "NOT_EQUIVALENT_OR_UNPROVEN"
            return {
                "ok": False,
                "verdict": verdict,
                "method": "equiv",
                "frontend": resolved_fe,
                "top_module": top_module,
                "elapsed_sec": res.elapsed_sec,
                "timed_out": res.timed_out,
                "total_equiv_points": total_pts,
                "proven_points": proven_pts,
                "unproven_points": unproven_pts,
                "generated_ys": "\n".join(ys_equiv) + "\n",
                "log_tail": "\n".join(out.splitlines()[-40:]),
            }

        # Default ('auto' / 'auto_dprove'): go directly to reset/warmup-aware miter + ABC dprove
        return _run_auto_miter_dprove(
            gold_il=gold_il,
            gate_il=gate_il,
            top_module=top_module,
            del_cmds=del_cmds,
            clock_signals=clock_signals,
            reset_signal=reset_signal,
            reset_signals=reset_signals,
            reset_active_low=reset_active_low,
            reset_cycles=reset_cycles,
            warmup_cycles=warmup_cycles,
            valid_qualified_outputs=valid_qualified_outputs,
            keep_traces=keep_traces,
            resolved_fe=resolved_fe,
            timeout_sec=timeout_sec,
            workdir=workdir,
            config=config,
        )
    finally:
        cleanup_workdir(workdir)


def _is_reset_active_low(name: str, override: Optional[bool]) -> bool:
    if override is not None:
        return bool(override)
    low = name.lower()
    return low.endswith(("_n", "_ni", "rstn", "rstn_i", "resetn", "resetn_i", "rst_b", "reset_b"))


def _detect_clocks_and_resets(
    in_ports: dict[str, int],
    *,
    clock_signals: Optional[Sequence[str]],
    reset_signal: Optional[str],
    reset_signals: Optional[Sequence[str]],
) -> tuple[list[str], list[str]]:
    one_bit_inputs = [p for p, w in in_ports.items() if w == 1]

    if clock_signals:
        clks = [c for c in clock_signals if c in in_ports]
    else:
        clks = []
        for p in one_bit_inputs:
            pl = p.lower()
            if pl in ("clk", "clock", "aclk", "pclk", "hclk", "sclk", "fclk", "i_clk", "clk_i") or re.search(
                r"(^|_)(i_|w|r|tx|rx|sys|core|bus|ref|p|h|s|a)?cl(k|ock)\d*(_i)?$", pl
            ):
                clks.append(p)

    # `reset_signals=[]` is an explicit "no reset" request (unconstrained zero-init miter);
    # only `None` falls through to `reset_signal` / name-based auto-detection.
    if reset_signals is not None:
        rsts = [r for r in reset_signals if r in in_ports]
    elif reset_signal:
        rsts = [reset_signal] if reset_signal in in_ports else []
    else:
        rsts = []
        for p in one_bit_inputs:
            pl = p.lower()
            if pl in (
                "rst_n", "reset_n", "aresetn", "srst_n", "rst", "reset",
                "srst", "arst", "arst_n", "rst_ni", "rst_i", "rstn_i", "i_rst_n", "i_rst",
            ) or re.search(
                r"(^|_)(i_|w|r|tx|rx|sys|core|bus|a|s)?r(st|eset)(_?[nb])?\d*(_?i)?$", pl
            ):
                rsts.append(p)

    return clks, rsts


def _dump_sec_cex_vcd(
    *,
    gold_il: Path,
    gate_il: Path,
    miter_sv: Path,
    miter_top: str,
    cex_frame: Optional[int],
    defines: Optional[Sequence[str]],
    include_dirs: Optional[Sequence[str | Path]],
    workdir: Path,
    config: FPVConfig,
) -> list[str]:
    """Replay a short bounded smtbmc check on a disproved SEC miter to produce a readable VCD trace."""
    smt2_path = workdir / "sec_cex.smt2"
    vcd_path = workdir / "sec_cex.vcd"
    inc_flags = " ".join(f"-I{to_posix_path(inc)}" for inc in (include_dirs or []))
    def_lines = [f"read -define {d}" for d in (defines or [])]
    ys_lines = [
        f"read_rtlil {to_posix_path(gold_il)}",
        f"read_rtlil {to_posix_path(gate_il)}",
        *def_lines,
        re.sub(r"\s+", " ", f"read -formal -sv {inc_flags} {to_posix_path(miter_sv)}".strip()),
        f"prep -top {miter_top}",
        "flatten",
        "async2sync",
        "chformal -lower",
        "opt_clean",
        "memory_map",
        "opt -fast",
        "dffunmap",
        "setundef -zero -init",
        "setundef -anyseq",
        f"write_smt2 -wires {to_posix_path(smt2_path)}",
    ]
    ys_file = workdir / "dump_cex.ys"
    ys_file.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")
    r_ys = run_command(
        [config.tool_path("yosys"), "-q", "-s", str(ys_file)],
        cwd=workdir,
        timeout_sec=60,
        config=config,
    )
    if r_ys.returncode != 0 or not smt2_path.exists():
        return []

    steps = max(4, min((cex_frame + 3) if cex_frame is not None else 20, 40))
    run_command(
        [
            config.tool_path("yosys-smtbmc"),
            "-s",
            config.default_smt_solver(),
            "-t",
            str(steps),
            "--dump-vcd",
            str(vcd_path),
            str(smt2_path),
        ],
        cwd=workdir,
        timeout_sec=60,
        config=config,
    )
    if not vcd_path.exists() or vcd_path.stat().st_size == 0:
        return []
    trace_dir = retain_artifact_dir(create_isolated_workdir("ai4fpv_sec_cex_"))
    dst = trace_dir / "sec_cex.vcd"
    shutil.copy2(vcd_path, dst)
    return [str(dst)]


def _run_auto_miter_dprove(
    *,
    gold_il: Path,
    gate_il: Path,
    top_module: str,
    del_cmds: list[str],
    clock_signals: Optional[Sequence[str]],
    reset_signal: Optional[str],
    reset_signals: Optional[Sequence[str]],
    reset_active_low: Optional[bool],
    reset_cycles: int,
    warmup_cycles: int,
    valid_qualified_outputs: Optional[dict[str, Sequence[str]]],
    keep_traces: bool,
    resolved_fe: str,
    timeout_sec: int,
    workdir: Path,
    config: FPVConfig,
) -> dict[str, Any]:
    """
    Build a reset/warmup-aware miter (supporting single or multiple clocks/resets and optional
    valid-qualified data outputs) from gold.il and gate.il, and prove unbounded equivalence via
    ABC `fold; scleanup; pdr`. On NOT_EQUIVALENT with keep_traces=True, dumps a readable VCD.
    """
    aig_path = workdir / "auto_miter.aig"
    gold_json = workdir / "gold_ports.json"
    r_p = run_command(
        [
            config.tool_path("yosys"),
            "-q",
            "-p",
            f"read_rtlil {to_posix_path(gold_il)}; write_json {to_posix_path(gold_json)}",
        ],
        cwd=workdir,
        timeout_sec=60,
        config=config,
    )
    in_ports: dict[str, int] = {}
    out_ports: dict[str, int] = {}
    if r_p.returncode == 0 and gold_json.exists():
        import json as _json

        gmod = _json.loads(gold_json.read_text(encoding="utf-8")).get("modules", {}).get("gold", {})
        for pname, pinfo in gmod.get("ports", {}).items():
            w = len(pinfo.get("bits", []))
            if pinfo.get("direction") == "input":
                in_ports[pname] = w
            elif pinfo.get("direction") == "output":
                out_ports[pname] = w

    clks, rsts = _detect_clocks_and_resets(
        in_ports,
        clock_signals=clock_signals,
        reset_signal=reset_signal,
        reset_signals=reset_signals,
    )

    miter_sv: Optional[Path] = None
    if clks and rsts and out_ports:
        ignored = set()
        for cmd in del_cmds:
            m = re.search(r"gold/w:(\S+)", cmd)
            if m:
                ignored.add(m.group(1))
        chk_outs = [p for p in out_ports if p not in ignored]

        # Build valid-qualified output map: output -> qualifier valid signal
        qual_map: dict[str, str] = {}
        for v_sig, dep_outs in (valid_qualified_outputs or {}).items():
            if v_sig in out_ports:
                for do in dep_outs:
                    qual_map[do] = v_sig

        # For multi-clock designs, unify all clocks under one primary `f_clk` in the miter
        # (rate ratios come from free valid/ready inputs, matching standard synchronous SEC).
        multi_clk = len(clks) > 1
        drv_clk = "f_sec_clk" if multi_clk else clks[0]

        port_decls: list[str] = []
        if multi_clk:
            port_decls.append(f"    input wire {drv_clk}")
        for p, w in in_ports.items():
            if multi_clk and p in clks:
                continue
            port_decls.append(f"    input wire [{w-1}:0] {p}" if w > 1 else f"    input wire {p}")

        wire_decls: list[str] = []
        gold_conns: list[str] = []
        gate_conns: list[str] = []
        for p in in_ports:
            src = drv_clk if (multi_clk and p in clks) else p
            gold_conns.append(f".{p}({src})")
            gate_conns.append(f".{p}({src})")

        uncond_terms: list[str] = []
        qual_groups: dict[str, list[str]] = {}
        for p in out_ports:
            w = out_ports[p]
            rng = f"[{w-1}:0] " if w > 1 else ""
            wire_decls.append(f"    wire {rng}g_{p}, t_{p};")
            gold_conns.append(f".{p}(g_{p})")
            gate_conns.append(f".{p}(t_{p})")
            if p in chk_outs:
                if p in qual_map:
                    qual_groups.setdefault(qual_map[p], []).append(f"(g_{p} === t_{p})")
                else:
                    uncond_terms.append(f"(g_{p} === t_{p})")

        rst_active_terms = [f"!{r}" if _is_reset_active_low(r, reset_active_low) else f"{r}" for r in rsts]
        all_rst_active = " && ".join(f"({t})" for t in rst_active_terms)
        any_rst_active = " || ".join(f"({t})" for t in rst_active_terms)

        assert_lines: list[str] = []
        if uncond_terms:
            assert_lines.append(f"        assert ({' && '.join(uncond_terms)});")
        for v_sig, q_terms in qual_groups.items():
            assert_lines.append(f"        if (g_{v_sig}) assert ({' && '.join(q_terms)});")
        if not assert_lines:
            assert_lines.append("        assert (1'b1);")

        r_cyc = max(1, int(reset_cycles))
        w_cyc = max(r_cyc, int(warmup_cycles))
        cnt_w = max(2, (w_cyc + 2).bit_length())
        miter_sv = workdir / "auto_miter.sv"
        if r_cyc == 1 and int(warmup_cycles) <= 0:
            ctrl_lines = [
                "    reg f_init_done = 1'b0;",
                f"    always @(posedge {drv_clk}) f_init_done <= 1'b1;",
                f"    always @(*) if (!f_init_done) assume ({all_rst_active});",
                f"    always @(posedge {drv_clk}) if (f_init_done && !({any_rst_active})) begin",
                *assert_lines,
                "    end",
            ]
        else:
            ctrl_lines = [
                f"    reg [{cnt_w-1}:0] f_cyc = {cnt_w}'d0;",
                f"    always @(posedge {drv_clk}) if (f_cyc < {cnt_w}'d{w_cyc}) f_cyc <= f_cyc + 1'b1;",
                f"    always @(*) if (f_cyc < {cnt_w}'d{r_cyc}) assume ({all_rst_active});",
                f"    always @(posedge {drv_clk}) if ((f_cyc >= {cnt_w}'d{w_cyc}) && !({any_rst_active})) begin",
                *assert_lines,
                "    end",
            ]
        miter_sv.write_text(
            "\n".join(
                [
                    "module auto_sec_miter (",
                    ",\n".join(port_decls),
                    ");",
                    *wire_decls,
                    f"    gold u_gold ({', '.join(gold_conns)});",
                    f"    gate u_gate ({', '.join(gate_conns)});",
                    *ctrl_lines,
                    "endmodule",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ys_lines = [
            f"read_rtlil {to_posix_path(gold_il)}",
            f"read_rtlil {to_posix_path(gate_il)}",
            f"read -formal -sv {to_posix_path(miter_sv)}",
            "prep -top auto_sec_miter",
            "flatten",
            "async2sync",
            "chformal -lower",
            "chformal -live -fair -cover -remove",
            "opt_clean",
            "memory_map",
            "opt -fast",
            "techmap",
            "opt -fast",
            "dffunmap",
            "setundef -zero -init",
            "setundef -anyseq",
            "aigmap",
            "opt_clean",
            f"write_aiger -zinit {to_posix_path(aig_path)}",
        ]
    else:
        ys_lines = [
            f"read_rtlil {to_posix_path(gold_il)}",
            f"read_rtlil {to_posix_path(gate_il)}",
            *del_cmds,
            "miter -equiv -flatten -make_assert gold gate miter",
            "hierarchy -top miter",
            "chformal -lower",
            "chformal -live -fair -cover -remove",
            "opt_clean",
            "techmap",
            "opt -fast",
            "dffunmap",
            "setundef -zero -init",
            "setundef -anyseq",
            "aigmap",
            "opt_clean",
            f"write_aiger -zinit {to_posix_path(aig_path)}",
        ]

    ys_file = workdir / "auto_miter.ys"
    ys_file.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")
    r_ys = run_command(
        [config.tool_path("yosys"), "-q", "-s", str(ys_file)],
        cwd=workdir,
        timeout_sec=min(timeout_sec, 180),
        config=config,
    )
    if r_ys.returncode != 0 or not aig_path.exists():
        return {
            "ok": False,
            "verdict": "ERROR",
            "stage": "auto_miter_aiger",
            "frontend": resolved_fe,
            "error": r_ys.combined_output[-3000:],
        }

    # dprove (bmc2 -> latch-corr -> fraig -> retiming -> k-step -> pdr) is orders of magnitude
    # faster than raw pdr on large SEC miters (10k+ latches with structurally similar registers).
    abc_res = run_command(
        [
            config.tool_path("yosys-abc"),
            "-c",
            f"read_aiger {to_posix_path(aig_path)}; fold; scleanup; print_stats; dprove -v -T {int(timeout_sec)}",
        ],
        cwd=workdir,
        timeout_sec=timeout_sec + 30,
        config=config,
    )
    out = abc_res.combined_output
    proved = bool(re.search(r"Property proved|Networks are equivalent", out, re.IGNORECASE))
    disproved = bool(re.search(r"Output \d+ of miter .* was asserted|NOT EQUIVALENT|Property DISPROVED", out, re.IGNORECASE))
    cex_m = re.search(r"was asserted in frame (\d+)", out)
    cex_frame = int(cex_m.group(1)) if cex_m else None

    if abc_res.timed_out:
        verdict = "TIMEOUT"
    elif proved and not disproved:
        verdict = "EQUIVALENT"
    elif disproved:
        verdict = "NOT_EQUIVALENT"
    else:
        # Fallback to standalone PDR if dprove finished early as UNDECIDED
        rem = max(10, int(timeout_sec - abc_res.elapsed_sec))
        pdr_res = run_command(
            [
                config.tool_path("yosys-abc"),
                "-c",
                f"read_aiger {to_posix_path(aig_path)}; fold; scleanup; pdr -T {rem}",
            ],
            cwd=workdir,
            timeout_sec=rem + 20,
            config=config,
        )
        out = out + "\n--- fallback pdr ---\n" + pdr_res.combined_output
        proved2 = bool(re.search(r"Property proved|Networks are equivalent", pdr_res.combined_output, re.IGNORECASE))
        disproved2 = bool(
            re.search(r"Output \d+ of miter .* was asserted|NOT EQUIVALENT|Property DISPROVED", pdr_res.combined_output, re.IGNORECASE)
        )
        cex_m2 = re.search(r"was asserted in frame (\d+)", pdr_res.combined_output)
        if cex_m2:
            cex_frame = int(cex_m2.group(1))
        if pdr_res.timed_out:
            verdict = "TIMEOUT"
        elif proved2 and not disproved2:
            verdict = "EQUIVALENT"
        elif disproved2:
            verdict = "NOT_EQUIVALENT"
        else:
            verdict = "UNDECIDED"

    trace_files: list[str] = []
    if verdict == "NOT_EQUIVALENT" and keep_traces and miter_sv is not None:
        trace_files = _dump_sec_cex_vcd(
            gold_il=gold_il,
            gate_il=gate_il,
            miter_sv=miter_sv,
            miter_top="auto_sec_miter",
            cex_frame=cex_frame,
            defines=None,
            include_dirs=None,
            workdir=workdir,
            config=config,
        )

    actual_miter_mode = "reset_aware_sv" if miter_sv is not None else "unconstrained_zero_init"
    multi_clock_unified = (miter_sv is not None) and (len(clks) > 1)
    sec_warnings: list[str] = []
    if actual_miter_mode == "unconstrained_zero_init" and reset_signals is not None and not list(reset_signals):
        sec_warnings.append(
            "Unconstrained zero-init `miter -equiv` used as requested by `reset_signals=[]`: all registers "
            "start at 0 and no reset sequence is applied."
        )
    elif actual_miter_mode == "unconstrained_zero_init":
        sec_warnings.append(
            f"Fell back to unconstrained zero-init `miter -equiv` (clocks_detected={clks}, "
            f"resets_detected={rsts}). If the design has non-standard clock/reset names, pass "
            "`clock_signals` and `reset_signals` explicitly."
        )
    if multi_clock_unified:
        sec_warnings.append(
            f"Multi-clock SEC unified clocks {clks} onto one synchronous clock in the miter; "
            "asynchronous phase/CDC timing between clocks is not modeled."
        )

    return {
        "ok": verdict == "EQUIVALENT",
        "verdict": verdict,
        "method": "auto_dprove",
        "actual_miter_mode": actual_miter_mode,
        "equivalence_semantics": (
            "reset_unbounded_dprove" if actual_miter_mode == "reset_aware_sv" else "unconstrained_zero_init_dprove"
        ),
        "frontend": resolved_fe,
        "top_module": top_module,
        "clocks_detected": clks,
        "clocks_unified": clks,
        "multi_clock_unified": multi_clock_unified,
        "resets_detected": rsts,
        "resets_constrained": rsts if actual_miter_mode == "reset_aware_sv" else [],
        "warnings": sec_warnings,
        "cex_frame": cex_frame,
        "trace_files": trace_files,
        "elapsed_sec": abc_res.elapsed_sec,
        "timed_out": abc_res.timed_out,
        "generated_ys": "\n".join(ys_lines) + "\n",
        "log_tail": "\n".join(out.splitlines()[-35:]),
    }


def _detect_miter_module_names(miter_text: str, top_module: str) -> tuple[str, str]:
    """Detect what module names the user's miter instantiates for gold and gate."""
    clean = re.sub(r"//.*", "", miter_text)
    clean = re.sub(r"/\*.*?\*/", "", clean, flags=re.DOTALL)
    # 1. Explicit common pairs
    candidates = [
        (f"{top_module}_gold", top_module),
        (f"{top_module}_rtl", f"{top_module}_gate"),
        (f"{top_module}_gold", f"{top_module}_gate"),
        (f"gold_{top_module}", f"gate_{top_module}"),
        ("gold", "gate"),
    ]
    for g_name, t_name in candidates:
        if re.search(rf"\b{re.escape(g_name)}\b", clean) and re.search(rf"\b{re.escape(t_name)}\b", clean):
            return g_name, t_name
    # 2. Generic gold_<suffix> / gate_<suffix> pair (e.g. gold_ctc / gate_ctc)
    gold_hits = re.findall(r"\b(gold_[A-Za-z0-9_]+)\b", clean)
    for gh in gold_hits:
        suffix = gh[len("gold_"):]
        cand_gate = f"gate_{suffix}"
        if re.search(rf"\b{re.escape(cand_gate)}\b", clean):
            return gh, cand_gate
    return f"{top_module}_gold", top_module


def _run_miter_dprove(
    *,
    gold_files: Sequence[str | Path],
    gate_files: Sequence[str | Path],
    top_module: str,
    miter_file: str | Path,
    miter_top: str,
    gold_module_name: Optional[str],
    gate_module_name: Optional[str],
    frontend: str,
    gate_frontend: str,
    params: Optional[dict[str, Any]],
    gate_params: Optional[dict[str, Any]],
    defines: Optional[Sequence[str]],
    include_dirs: Optional[Sequence[str | Path]],
    gate_overwrite: bool,
    keep_traces: bool,
    timeout_sec: int,
    workdir: Path,
    config: FPVConfig,
) -> dict[str, Any]:
    """
    Elaborate gold and gate independently into flattened RTLIL files (eliminating module
    re-definition collisions when gold & gate share submodule/top names), load both into
    the user's custom miter, fold assumes, and prove via ABC `dprove`.
    """
    mp = Path(miter_file).resolve()
    miter_text = mp.read_text(encoding="utf-8", errors="replace")
    det_gold, det_gate = _detect_miter_module_names(miter_text, top_module)
    gold_mod_name = gold_module_name or det_gold
    gate_mod_name = gate_module_name or det_gate

    # Stage 1 & 2: Elaborate gold and gate separately so shared submodules never collide
    resolved_fe, gold_read = build_read_commands(
        gold_files,
        top=top_module,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        formal=False,
        config=config,
    )
    _, gate_read = build_read_commands(
        gate_files,
        top=top_module,
        frontend=gate_frontend,
        defines=defines if gate_frontend == frontend else None,
        include_dirs=include_dirs if gate_frontend == frontend else None,
        params=gate_params,
        formal=False,
        overwrite=gate_overwrite,
        config=config,
    )

    gold_il = workdir / "m_gold.il"
    gate_il = workdir / "m_gate.il"
    (workdir / "m_gold.ys").write_text(
        "\n".join(
            list(gold_read)
            + [
                f"hierarchy -top {top_module}",
                f"rename -top {gold_mod_name}",
                "proc",
                "flatten",
                "opt_clean",
                "memory_map",
                "opt -fast",
                "async2sync",
                f"write_rtlil {to_posix_path(gold_il)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (workdir / "m_gate.ys").write_text(
        "\n".join(
            list(gate_read)
            + [
                f"hierarchy -top {top_module}",
                f"rename -top {gate_mod_name}",
                "proc",
                "flatten",
                "opt_clean",
                "memory_map",
                "opt -fast",
                "async2sync",
                f"write_rtlil {to_posix_path(gate_il)}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    for stage, ys_name in (("elaborate_gold", "m_gold.ys"), ("elaborate_gate", "m_gate.ys")):
        r = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(workdir / ys_name)],
            cwd=workdir,
            timeout_sec=min(timeout_sec, 180),
            config=config,
        )
        if r.returncode != 0:
            return {
                "ok": False,
                "verdict": "ERROR",
                "stage": stage,
                "frontend": resolved_fe,
                "error": r.combined_output[-3000:],
            }

    # Stage 3: Load stashed gold.il + gate.il + miter_file and export AIGER
    aig_path = workdir / "miter.aig"
    inc_flags = " ".join(f"-I{to_posix_path(inc)}" for inc in (include_dirs or []))
    def_lines = [f"read -define {d}" for d in (defines or [])]
    ys_lines = [
        f"read_rtlil {to_posix_path(gold_il)}",
        f"read_rtlil {to_posix_path(gate_il)}",
        *def_lines,
        re.sub(r"\s+", " ", f"read -formal -sv {inc_flags} {to_posix_path(mp)}".strip()),
        f"prep -top {miter_top}",
        "flatten",
        "async2sync",
        "chformal -lower",
        "chformal -live -fair -cover -remove",
        "opt_clean",
        "memory_map",
        "opt -fast",
        "techmap",
        "opt -fast",
        "dffunmap",
        "setundef -zero -init",
        "setundef -anyseq",
        "aigmap",
        "opt_clean",
        "stat",
        f"write_aiger -zinit {to_posix_path(aig_path)}",
    ]
    ys_file = workdir / "miter.ys"
    ys_file.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")

    r_ys = run_command(
        [config.tool_path("yosys"), "-q", "-s", str(ys_file)],
        cwd=workdir,
        timeout_sec=min(timeout_sec, 240),
        config=config,
    )
    if r_ys.returncode != 0 or not aig_path.exists():
        return {
            "ok": False,
            "verdict": "ERROR",
            "stage": "yosys_miter",
            "frontend": resolved_fe,
            "gold_module_name": gold_mod_name,
            "gate_module_name": gate_mod_name,
            "error": r_ys.combined_output[-3000:],
        }

    # IMPORTANT: `fold` folds AIGER constraints (`assume`) into assertion POs before `dprove`!
    abc_res = run_command(
        [
            config.tool_path("yosys-abc"),
            "-c",
            f"read_aiger {to_posix_path(aig_path)}; fold; scleanup; print_stats; dprove -v -T {int(timeout_sec)}",
        ],
        cwd=workdir,
        timeout_sec=timeout_sec + 30,
        config=config,
    )
    out = abc_res.combined_output
    proved = bool(re.search(r"Networks are equivalent|Property proved", out))
    disproved = bool(re.search(r"NOT EQUIVALENT|was asserted|Counter-example|Property DISPROVED", out))
    cex_m = re.search(r"was asserted in frame (\d+)", out)
    cex_frame = int(cex_m.group(1)) if cex_m else None

    if abc_res.timed_out:
        verdict = "TIMEOUT"
    elif proved and not disproved:
        verdict = "EQUIVALENT"
    elif disproved:
        verdict = "NOT_EQUIVALENT"
    else:
        verdict = "UNDECIDED"

    trace_files: list[str] = []
    if verdict == "NOT_EQUIVALENT" and keep_traces:
        trace_files = _dump_sec_cex_vcd(
            gold_il=gold_il,
            gate_il=gate_il,
            miter_sv=mp,
            miter_top=miter_top,
            cex_frame=cex_frame,
            defines=defines,
            include_dirs=include_dirs,
            workdir=workdir,
            config=config,
        )

    return {
        "ok": verdict == "EQUIVALENT",
        "verdict": verdict,
        "method": "miter_dprove",
        "frontend": resolved_fe,
        "miter_top": miter_top,
        "gold_module_name": gold_mod_name,
        "gate_module_name": gate_mod_name,
        "cex_frame": cex_frame,
        "trace_files": trace_files,
        "elapsed_sec": abc_res.elapsed_sec,
        "timed_out": abc_res.timed_out,
        "generated_ys": "\n".join(ys_lines) + "\n",
        "log_tail": "\n".join(out.splitlines()[-40:]),
    }


def run_sec_netlist(
    rtl_files: Sequence[str | Path],
    synplify_vm_file: Optional[str | Path] = None,
    top_module: str = "",
    *,
    extra_prim_files: Optional[Sequence[str | Path]] = None,
    shared_stub_files: Optional[Sequence[str | Path]] = None,
    use_builtin_prims: bool = True,
    method: str = "auto",  # "auto" | "equiv" | "auto_dprove" | "miter_dprove"
    miter_file: Optional[str | Path] = None,
    miter_top: Optional[str] = None,
    gold_module_name: Optional[str] = None,
    gate_module_name: Optional[str] = None,
    frontend: str = "auto",
    params: Optional[dict[str, Any]] = None,
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    ignore_ports: Optional[Sequence[str]] = None,
    clock_signals: Optional[Sequence[str]] = None,
    reset_signal: Optional[str] = None,
    reset_signals: Optional[Sequence[str]] = None,
    reset_active_low: Optional[bool] = None,
    reset_cycles: int = 1,
    warmup_cycles: int = 0,
    valid_qualified_outputs: Optional[dict[str, Sequence[str]]] = None,
    keep_traces: bool = True,
    seq_depth: int = 4,
    induct_steps: int = 10,
    technology: Optional[str] = None,
    part: Optional[str] = None,
    package: Optional[str] = None,
    speed_grade: Optional[str] = None,
    timeout_sec: int = 300,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Run RTL-vs-Synplify (.vm) netlist SEC:
      0. If `synplify_vm_file` is omitted, invokes Synplify Pro automatically in an isolated
         workspace to synthesize `rtl_files` into a temporary `.vm` netlist (cleaned up on exit).
      1. Audits all primitives in the .vm netlist against the installed built-in primitive libraries
         (see models_catalog) + extra_prim_files.
         Fails immediately with an explicit missing-primitive list if any cell lacks a Yosys model.
      2. Runs prep_synplify_vm() to convert INIT*/INJECT string attributes into numeric parameters.
      3. Parses gold RTL with `frontend` + `params` + `defines` + `include_dirs`, and ALWAYS parses
         the synthesized `.vm` netlist + primitives with Yosys native Verilog (`-overwrite`, no `params`)
         so Synplify escaped identifiers (`\\in_d_ibuf[0] `) never crash `read_slang`.
    """
    if not top_module:
        raise ValueError("`top_module` is required for run_sec_netlist.")

    prim_files: list[Path] = []
    builtin_missing = False
    if use_builtin_prims:
        builtin = builtin_sec_primitive_files(config)
        prim_files.extend(builtin)
        builtin_missing = not builtin
    for pf in extra_prim_files or []:
        prim_files.append(Path(pf).resolve())
    shared_paths = [Path(sf).resolve() for sf in (shared_stub_files or [])]
    for sf in shared_paths:
        if sf not in prim_files:
            prim_files.append(sf)

    workdir = create_isolated_workdir("ai4fpv_sec_vm_")
    try:
        auto_synthesized = False
        synplify_summary: Optional[dict[str, Any]] = None
        if synplify_vm_file is None:
            from .synplify_engine import run_synplify

            synth_vm = workdir / f"{top_module}.vm"
            synth_inputs = [*rtl_files, *shared_paths]
            syn_res = run_synplify(
                files=synth_inputs,
                top=top_module,
                mode="synthesize",
                defines=defines,
                include_dirs=include_dirs,
                params=params,
                technology=technology,
                part=part,
                package=package,
                speed_grade=speed_grade,
                disable_io_insertion=True,
                output_vm_path=synth_vm,
                keep_vm=False,
                timeout_sec=timeout_sec,
                config=config,
            )
            synplify_summary = {
                "ok": syn_res.get("ok"),
                "device": syn_res.get("device"),
                "elapsed_sec": syn_res.get("elapsed_sec"),
                "warning_count": syn_res.get("warning_count", 0),
                "error_count": syn_res.get("error_count", 0),
                "inferred_latch_count": syn_res.get("inferred_latch_count", 0),
                "inferred_latches": syn_res.get("inferred_latches", []),
                "register_bits": syn_res.get("register_bits"),
                "resource_usage": syn_res.get("resource_usage", {}),
                "generated_prj": syn_res.get("generated_prj"),
            }
            if not syn_res.get("ok") or not synth_vm.is_file():
                return {
                    "ok": False,
                    "verdict": "SYNTHESIS_FAILED",
                    "auto_synthesized": True,
                    "synplify_summary": synplify_summary,
                    "error": syn_res.get("error") or "Automatic Synplify Pro synthesis failed before SEC.",
                    "log_tail": syn_res.get("log_tail", ""),
                }
            vm_src = synth_vm
            auto_synthesized = True
        else:
            vm_src = Path(synplify_vm_file).resolve()

        audit = audit_netlist_primitives(vm_src, prim_files, config=config)
        if not audit["ok"]:
            out_fail: dict[str, Any] = {
                "ok": False,
                "verdict": "MISSING_PRIMITIVES",
                "primitive_audit": audit,
                "error": (
                    f"Synplify netlist instantiates primitives with no Yosys behavioural model: "
                    f"{audit['missing_primitives']}. Supply gate-only primitive models via extra_prim_files, "
                    "or align both gold & gate at the IP/hard-macro boundary via shared_stub_files."
                    + (
                        " Note: this edition of AI4FPV does not include built-in primitive models, so every "
                        "primitive in the netlist needs a model from extra_prim_files."
                        if builtin_missing
                        else ""
                    )
                ),
            }
            if auto_synthesized:
                out_fail["auto_synthesized"] = True
                out_fail["synplify_summary"] = synplify_summary
            return out_fail

        converted, n_repl = prep_synplify_vm(vm_src.read_text(encoding="utf-8", errors="replace"))
        prepped_vm = workdir / f"prepped_{vm_src.name}"
        prepped_vm.write_text(converted, encoding="utf-8")

        gold_files_all = [Path(f).resolve() for f in rtl_files]
        for sf in shared_paths:
            if sf not in gold_files_all:
                gold_files_all.append(sf)
        gate_files = [*prim_files, prepped_vm]
        result = run_sec_rtl(
            gold_files=gold_files_all,
            gate_files=gate_files,
            top_module=top_module,
            method=method,
            frontend=frontend,
            gate_frontend="yosys_sv",
            params=params,
            gate_params=None,
            defines=defines,
            include_dirs=include_dirs,
            ignore_ports=ignore_ports,
            miter_file=miter_file,
            miter_top=miter_top,
            gold_module_name=gold_module_name,
            gate_module_name=gate_module_name,
            clock_signals=clock_signals,
            reset_signal=reset_signal,
            reset_signals=reset_signals,
            reset_active_low=reset_active_low,
            reset_cycles=reset_cycles,
            warmup_cycles=warmup_cycles,
            valid_qualified_outputs=valid_qualified_outputs,
            gate_overwrite=True,
            keep_traces=keep_traces,
            seq_depth=seq_depth,
            induct_steps=induct_steps,
            timeout_sec=timeout_sec,
            config=config,
        )
        result["primitive_audit"] = audit
        result["prep_vm_replacements"] = n_repl
        if auto_synthesized:
            result["auto_synthesized"] = True
            result["synplify_summary"] = synplify_summary
        return result
    finally:
        cleanup_workdir(workdir)
