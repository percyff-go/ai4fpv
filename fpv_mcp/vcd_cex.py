"""Structured VCD counterexample (CEX) and k-induction trace inspector for AI agents."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional, Sequence


def _format_vec(bits: str) -> str:
    b = bits.lower()
    if "x" in b or "z" in b or len(b) <= 4:
        return b
    try:
        return f"0x{int(b, 2):x}"
    except ValueError:
        return b


def parse_vcd(vcd_path: str | Path) -> dict[str, Any]:
    """Parse a SymbiYosys VCD file into signal metadata and per-timestep values."""
    path = Path(vcd_path)
    if not path.exists():
        raise FileNotFoundError(f"VCD trace not found: {path}")

    scope: list[str] = []
    id_to_signals: dict[str, list[str]] = {}
    signal_widths: dict[str, int] = {}
    values: dict[str, dict[int, str]] = {}
    times: list[int] = []
    version = ""
    in_version = False
    cur_t = 0

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            if in_version:
                if "$end" in line:
                    version = (version + " " + line.replace("$end", "")).strip()
                    in_version = False
                else:
                    version = (version + " " + line).strip()
                continue
            if line.startswith("$version"):
                rest = line[len("$version") :].strip()
                if "$end" in rest:
                    version = rest.replace("$end", "").strip()
                else:
                    version = rest
                    in_version = True
            elif line.startswith("$scope"):
                parts = line.split()
                if len(parts) >= 3:
                    scope.append(parts[2])
            elif line.startswith("$upscope"):
                if scope:
                    scope.pop()
            elif line.startswith("$var"):
                parts = line.split()
                if len(parts) >= 5:
                    width = int(parts[2]) if parts[2].isdigit() else 1
                    vid = parts[3]
                    name = parts[4]
                    # Strip leading testbench/smt_clock pseudo-root if depth > 1
                    full = ".".join(scope[1:] + [name]) if len(scope) > 1 else ".".join(scope + [name])
                    id_to_signals.setdefault(vid, []).append(full)
                    signal_widths[full] = width
            elif line.startswith("#"):
                try:
                    cur_t = int(line[1:])
                    times.append(cur_t)
                except ValueError:
                    pass
            elif line[0] in "01xzXZ":
                vid = line[1:]
                if vid in id_to_signals:
                    for sig in id_to_signals[vid]:
                        values.setdefault(sig, {})[cur_t] = line[0]
            elif line[0] in "bB":
                parts = line.split()
                if len(parts) == 2 and parts[1] in id_to_signals:
                    fmt = _format_vec(parts[0][1:])
                    for sig in id_to_signals[parts[1]]:
                        values.setdefault(sig, {})[cur_t] = fmt

    uniq_times = sorted(set(times))
    return {
        "path": str(path),
        "version": version,
        "times": uniq_times,
        "signals": sorted(signal_widths.keys()),
        "widths": signal_widths,
        "values": values,
    }


def _is_witness(sig: str) -> bool:
    return "_witness_" in sig


def _match_one(all_signals: list[str], pat: str, include_witness: bool) -> list[str]:
    """Signals matching one user pattern: exact name / hierarchical suffix first, regex only as fallback."""
    pool = [s for s in all_signals if include_witness or "_witness_" in pat or not _is_witness(s)]
    exact = [s for s in pool if s == pat or s.endswith("." + pat)]
    if exact:
        return exact
    try:
        rx = re.compile(pat, re.IGNORECASE)
    except re.error:
        return []
    return [s for s in pool if rx.search(s)]


def _match_signals(
    all_signals: list[str],
    patterns: Optional[Sequence[str]],
    max_signals: Optional[int],
    include_witness: bool = False,
    unmatched: Optional[list[str]] = None,
    origin: Optional[dict[str, str]] = None,
) -> list[str]:
    if patterns:
        # Keep the caller's column order, and never let the default cap drop a requested signal.
        matched: list[str] = []
        for pat in patterns:
            hits = _match_one(all_signals, pat, include_witness)
            if not hits and unmatched is not None:
                unmatched.append(pat)
            for sig in hits:
                if sig not in matched:
                    matched.append(sig)
                    if origin is not None:
                        origin[sig] = pat
        cap = None if max_signals is None else max(max_signals, len(patterns))
        return matched[:cap] if cap is not None else matched

    # Default heuristic: skip internal Yosys `$` wires and clocks, prefer shallow signals + witness/assert signals
    filtered = [
        s for s in all_signals
        if "$" not in s and not s.startswith("_witness_") and not s.endswith("smt_clock")
    ]
    # Prefer signals with fewest hierarchy dots (top-level ports & harness state)
    filtered.sort(key=lambda s: (s.count("."), s))
    return filtered[:max_signals] if max_signals is not None else filtered


_MAX_CONSTANT_SIGNALS = 40


def inspect_cex(
    vcd_path: str | Path,
    *,
    signals: Optional[Sequence[str]] = None,
    max_signals: int = 20,
    max_steps: int = 60,
    only_changing_signals: bool = False,
    start_step: Optional[int] = None,
    end_step: Optional[int] = None,
    changes_only: bool = True,
    include_witness: bool = False,
    aliases: Optional[dict[str, str]] = None,
) -> dict[str, Any]:
    """
    Produce an AI-friendly Markdown timeline table and induction step-0 diagnosis from a VCD trace.

    Rows are one per clock cycle: SBY/smtbmc traces carry a `smt_clock` that toggles every half
    step, so only the clock-high timestamps are sampled (otherwise every cycle shows up twice).
    """
    parsed = parse_vcd(vcd_path)
    times: list[int] = parsed["times"]
    all_sigs: list[str] = parsed["signals"]
    vals: dict[str, dict[int, str]] = parsed["values"]

    # Detect witness / assertion failure flags in the VCD if present
    witness_sigs = [s for s in all_sigs if "_witness_" in s or "assert" in s.lower()]

    unmatched: list[str] = []
    origin: dict[str, str] = {}
    held_constant: list[str] = []  # matched, but dropped from the table by only_changing_signals
    if only_changing_signals and len(times) > 1:
        # Filter changing signals across ALL matching candidates BEFORE capping to max_signals
        candidates = _match_signals(all_sigs, signals, None, include_witness, unmatched, origin)
        changing = [s for s in candidates if len(set(vals.get(s, {}).values())) > 1]
        selected = (changing or candidates)[:max_signals]
        if changing:
            shown = set(changing)
            held_constant = [s for s in candidates if s not in shown]
    else:
        selected = _match_signals(all_sigs, signals, max_signals, include_witness, unmatched, origin)

    # Which timestamps are real clock cycles? Both smtbmc (`smt_clock`) and `yosys sim -r trace.yw`
    # (`$version Yosys`) emit step k at k*P and a clock-low half-step at k*P + P/2.
    sample_times = times
    half_step = None
    is_half_step_vcd = (
        any(s.endswith("smt_clock") for s in all_sigs)
        or "yosys" in str(parsed.get("version") or "").lower()
    )
    if len(times) >= 3 and is_half_step_vcd:
        deltas = {b - a for a, b in zip(times, times[1:])}
        if len(deltas) == 1:
            half_step = deltas.pop()
            sample_times = [t for t in times if ((t - times[0]) // half_step) % 2 == 0]

    # Reconstruct per-cycle state (values written on dropped half steps still carry forward)
    sample_set = set(sample_times)
    step_rows: list[dict[str, str]] = []
    last_val = {s: "?" for s in selected}
    for t in times:
        for s in selected:
            if t in vals.get(s, {}):
                last_val[s] = vals[s][t]
        if t in sample_set:
            step_rows.append(dict(last_val))

    total_steps = len(step_rows)
    lo = max(0, start_step) if start_step is not None else 0
    hi = min(total_steps - 1, end_step) if end_step is not None else total_steps - 1
    raw_window = list(range(lo, hi + 1))
    window = list(raw_window)

    # Drop rows identical to the previously shown one (always keep the window's first and last row)
    unchanged_rows_omitted = 0
    if changes_only and window:
        kept = [window[0]]
        for idx in window[1:]:
            if step_rows[idx] != step_rows[kept[-1]] or idx == window[-1]:
                kept.append(idx)
        unchanged_rows_omitted = len(window) - len(kept)
        window = kept

    # Still too long: show the head and the tail, and say exactly which steps were left out
    omitted_steps: Optional[str] = None
    if len(window) > max_steps:
        head_n = min(5, max_steps // 4)
        tail_n = max_steps - head_n
        omitted = window[head_n : len(window) - tail_n]
        omitted_steps = (
            f"steps {omitted[0]}..{omitted[-1]} ({len(omitted)} rows) omitted; "
            f"call again with start_step={omitted[0]}, end_step={omitted[-1]} to see them"
        )
        display_indices = window[:head_n] + [-1] + window[len(window) - tail_n :]
    else:
        display_indices = window

    # Build compact Markdown table; strip a redundant shared top-level prefix unless the caller
    # explicitly included that prefix in `signals`.
    alias_map = aliases or {}
    unaliased = [
        s for s in selected
        if not (alias_map.get(s) or alias_map.get(origin.get(s, "")) or alias_map.get(s.split(".")[-1]))
    ]
    common_prefix_stripped: Optional[str] = None
    if len(unaliased) >= 2 and all("." in s for s in unaliased):
        prefixes = {s.split(".", 1)[0] for s in unaliased}
        if len(prefixes) == 1:
            cand_prefix = next(iter(prefixes))
            caller_used_prefix = any(origin.get(s, "").startswith(cand_prefix + ".") for s in unaliased)
            stripped = [s[len(cand_prefix) + 1 :] for s in unaliased]
            if not caller_used_prefix and len(set(stripped)) == len(stripped):
                common_prefix_stripped = cand_prefix

    short_names = []
    for s in selected:
        alias = alias_map.get(s) or alias_map.get(origin.get(s, "")) or alias_map.get(s.split(".")[-1])
        if alias:
            short_names.append(alias)
        elif common_prefix_stripped and s.startswith(common_prefix_stripped + "."):
            rest = s[len(common_prefix_stripped) + 1 :]
            short_names.append(".".join(rest.split(".")[-2:]) if "." in rest else rest)
        else:
            short_names.append(".".join(s.split(".")[-2:]) if "." in s else s)
    header = "| step | " + " | ".join(short_names) + " |"
    sep = "|---:|" + "|".join("---" for _ in short_names) + "|"
    md_lines = [header, sep]
    for idx in display_indices:
        if idx == -1:
            md_lines.append("| ... | " + " | ".join("..." for _ in short_names) + " |")
        else:
            row = step_rows[idx]
            md_lines.append(f"| {idx} | " + " | ".join(row[s] for s in selected) + " |")

    is_induct = "induct" in Path(vcd_path).name.lower()
    step0_state = step_rows[0] if step_rows else {}

    # In an induction trace the unreachable part of step 0 is often a register that then never
    # changes (an FSM parked in an unused encoding). only_changing_signals drops exactly those from
    # the table, so report them separately instead of letting step_0_state look complete.
    extra: dict[str, Any] = {}
    if common_prefix_stripped:
        extra["common_prefix_stripped"] = common_prefix_stripped
    diagnosis_hint = ""
    if is_induct:
        diagnosis_hint = (
            "This is a k-induction counterexample (trace_induct.vcd). Inspect step_0_state: "
            "if step 0 starts in an unreachable combination of internal registers/counters/queues, "
            "add a helper invariant (assert, NOT assume) ruling out that unreachable state rather than editing RTL."
        )
        if held_constant:
            listed = held_constant[:_MAX_CONSTANT_SIGNALS]
            extra["step_0_constant_signals"] = {
                s: (vals[s][min(vals[s])] if vals.get(s) else "?") for s in listed
            }
            extra["constant_signals_omitted"] = len(held_constant) - len(listed)
            diagnosis_hint += (
                " only_changing_signals left out the signals that keep one value for the whole trace; they are "
                "in step_0_constant_signals. Read those too: a register stuck at an unreachable value is a "
                "typical cause"
                + (
                    f" ({extra['constant_signals_omitted']} more not listed: name the state registers in `signals`)."
                    if extra["constant_signals_omitted"]
                    else "."
                )
            )
    else:
        diagnosis_hint = (
            "This is a bounded/from-reset counterexample. Verify whether input assumptions at steps 0..N "
            "are legal protocol inputs; if legal, check whether the failing assertion reflects an RTL bug or a harness bug."
        )

    base_sampling = "one row per clock cycle" if half_step is not None else "one row per VCD timestamp"
    if unchanged_rows_omitted > 0:
        sampling_desc = (
            f"{base_sampling} (changes_only: {unchanged_rows_omitted} unchanged step(s) omitted; "
            "pass changes_only=False to show every step)"
        )
    else:
        sampling_desc = base_sampling

    return {
        "ok": True,
        "vcd_path": str(vcd_path),
        "trace_type": "k_induction_cex" if is_induct else "bmc_cex",
        "is_induction_trace": is_induct,
        "total_steps": total_steps,
        "total_signals_in_vcd": len(all_sigs),
        "displayed_signals": selected,
        "unmatched_patterns": unmatched,
        "rows_shown": sum(1 for i in display_indices if i != -1),
        "unchanged_rows_omitted": unchanged_rows_omitted,
        "omitted_steps": omitted_steps,
        "sampling": sampling_desc,
        "witness_signal_count": len(witness_sigs),
        "step_0_state": step0_state,
        **extra,
        "final_step_state": step_rows[-1] if step_rows else {},
        "diagnosis_hint": diagnosis_hint,
        "table_markdown": "\n".join(md_lines),
    }
