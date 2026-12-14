"""SymbiYosys (SBY) job runner and per-property AIGER+ABC PDR engine."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Optional, Sequence

from . import witness_wrapper
from .config import DEFAULT_CONFIG, FPVConfig, to_posix_path
from .remote import run_remote_bundle
from .runner import (
    RunControl,
    cleanup_workdir,
    create_isolated_workdir,
    retain_artifact_dir,
    run_command,
)
from .yosys_utils import (
    build_probe_and_cutpoint_commands,
    build_probe_keep_commands,
    build_read_commands,
    is_aux_data_file,
)


def _stage_existing_sby(src_sby: Path, workdir: Path) -> tuple[Path, list[str], dict[str, dict[str, Any]]]:
    """
    Rewrite an existing .sby into `workdir` with all relative `[files]` paths resolved
    to absolute POSIX paths so SBY can run with `cwd=workdir` (avoids Windows cross-drive
    `cd` bugs when repo is on D: and %TEMP% is on C:) without touching the source repo.
    Also extracts any task names declared under `[tasks]` and parsed `[options]` (`mode`, `depth`)
    per task (plus `""` for untagged/global options).
    """
    text = src_sby.read_text(encoding="utf-8", errors="replace")
    base_dir = src_sby.parent
    out_lines: list[str] = []
    tasks: list[str] = []
    task_opts: dict[str, dict[str, Any]] = {"": {}}
    section = ""

    for raw in text.splitlines():
        stripped = raw.strip()
        m_sec = re.match(r"^\[([^\]]+)\]\s*$", stripped)
        if m_sec:
            section = m_sec.group(1).strip().lower()
            out_lines.append(raw)
            continue

        if section == "tasks" and stripped and not stripped.startswith("#"):
            tname = stripped.split()[0]
            tasks.append(tname)
            task_opts.setdefault(tname, {})
            out_lines.append(raw)
            continue

        if section == "options" and stripped and not stripped.startswith("#"):
            m_tag = re.match(r"^([^:]+):\s*(.+)$", stripped)
            if m_tag:
                tags = m_tag.group(1).split()
                opt_body = m_tag.group(2).strip()
            else:
                tags = [""]
                opt_body = stripped
            parts = opt_body.split()
            if len(parts) >= 2:
                key, val = parts[0].lower(), parts[1]
                for tg in tags:
                    bucket = task_opts.setdefault(tg, {})
                    if key == "mode":
                        bucket["mode"] = val.lower()
                    elif key == "expect":
                        bucket["expect"] = val.lower()
                    elif key == "depth" and val.isdigit():
                        bucket["depth"] = int(val)
            out_lines.append(raw)
            continue

        if section == "files" and stripped and not stripped.startswith("#"):
            # Handle optional task prefix `tag:` or `tag1 tag2:` before path
            m_tag = re.match(r"^([^:]+:\s+)(.+)$", raw)
            if m_tag and not re.match(r"^[A-Za-z]:[/\\]", stripped):
                prefix, path_part = m_tag.group(1), m_tag.group(2).strip()
            else:
                prefix, path_part = "", stripped
            p = Path(path_part)
            resolved = p if p.is_absolute() else (base_dir / p).resolve()
            out_lines.append(f"{prefix}{to_posix_path(resolved)}")
            continue

        out_lines.append(raw)

    staged = workdir / src_sby.name
    staged.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
    return staged, tasks, task_opts


def _stage_files_unique(
    files: Sequence[str | Path],
    aux_files: Optional[Sequence[str | Path]],
    workdir: Path,
    notes: Optional[list[str]] = None,
) -> tuple[list[Path], list[Path], dict[str, Path]]:
    """
    Copy HDL files and auxiliary data files (.mem/.hex) into `workdir`, verifying no
    conflicting duplicate basenames exist.
    Returns (hdl_local_paths, aux_local_paths, file_map_for_remote).
    """
    hdl_local: list[Path] = []
    aux_local: list[Path] = []
    file_map: dict[str, Path] = {}

    all_inputs = [(f, False) for f in files] + [(f, True) for f in (aux_files or [])]
    for f, force_aux in all_inputs:
        fp = Path(f).resolve()
        if not fp.exists():
            raise FileNotFoundError(f"Input file not found: {fp}")
        if fp.name in file_map and file_map[fp.name] != fp:
            raise ValueError(
                f"Duplicate basename '{fp.name}' from different paths: '{file_map[fp.name]}' and '{fp}'."
            )
        dest = workdir / fp.name
        if not dest.exists():
            is_hdl = not (force_aux or is_aux_data_file(fp))
            data = fp.read_bytes() if is_hdl else b""
            if is_hdl and b"\r" in data:
                # Normalise line endings in the staged copy only. A file saved with doubled
                # carriage returns (CR CR LF, typically CRLF text re-written in text mode) makes
                # slang count every line twice, so reported source lines are ~2x the real ones;
                # a lone CR makes Yosys put the whole file on line 1.
                broken = b"\r\r\n" in data or b"\r" in data.replace(b"\r\n", b"")
                if broken and notes is not None:
                    notes.append(
                        f"'{fp.name}' has irregular line endings (doubled or lone carriage returns). The staged "
                        "copy was normalised so reported line numbers match the logical lines; fix the file on "
                        "disk, because other tools and editors may count its lines differently."
                    )
                data = data.replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                dest.write_bytes(data)
            else:
                shutil.copy2(fp, dest)
        file_map[fp.name] = fp
        if force_aux or is_aux_data_file(fp):
            if dest not in aux_local:
                aux_local.append(dest)
        else:
            if dest not in hdl_local:
                hdl_local.append(dest)

    return hdl_local, aux_local, file_map


def _collect_summary_text(root: Optional[Path]) -> str:
    """Read SBY's untruncated PASS/FAIL/UNKNOWN/ERROR/TIMEOUT summary files under `root`."""
    if root is None or not root.exists():
        return ""
    chunks: list[str] = []
    for name in ("PASS", "FAIL", "UNKNOWN", "TIMEOUT", "ERROR"):
        for p in sorted(root.rglob(name)):
            if p.is_file() and p.stat().st_size <= 5 * 1024 * 1024:
                try:
                    chunks.append(p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
    return "\n".join(chunks)


def normalize_property_name(name: str) -> str:
    return name.replace(".\\", ".").lstrip("\\")


# SBY prints --dump-yw/--dump-vcd trace_induct.* even when induction succeeds.
_INDUCTION_FAILURE = re.compile(
    r"\bTemporal induction failed\b|\breturned FAIL for induction\b|"
    r"\bStatus returned by engine for induction:\s*FAIL\b|"
    r"\bengine_\d+\.induction:[^\n]*\bStatus:\s*failed\b|"
    r"\bcounterexample trace \[induction\]|"
    r"\b(?:Writing trace to |counterexample trace:)[^\n]*trace_induct\.(?:vcd|yw)\b",
    re.IGNORECASE,
)


def _parse_sby_output(output: str, *, summary_text: str = "") -> dict[str, Any]:
    """Parse structured verdict, depth/frame progress, covers, and failed assertions from SBY output."""
    status = "ERROR"
    m_done = re.findall(r"DONE \((PASS|FAIL|ERROR|UNKNOWN|TIMEOUT)", output)
    if m_done:
        status = m_done[-1]
    # SBY's exit code is 0 exactly when the final status is one the task declared with
    # `expect` (default: pass). `DONE (FAIL, rc=0)` therefore means "failed as expected".
    m_rc = re.findall(r"DONE \((?:PASS|FAIL|ERROR|UNKNOWN|TIMEOUT), rc=(\d+)\)", output)
    sby_rc = int(m_rc[-1]) if m_rc else None

    # Track deepest COMPLETED BMC step or PDR frame.
    # For yosys-smtbmc, `Checking assertions in step N..` is logged BEFORE solving step N.
    # Track per-engine-stream pending step via a line state machine so interleaved prove streams
    # (engine_0.basecase vs engine_0.induction) never misattribute each other's Status lines:
    # a pending step is promoted to completed only when the SAME stream moves on to the next
    # step (`Checking assumptions/assertions`) or reports `Status: passed/failed`, `BMC failed!`,
    # or `Assert failed` (or the whole run ends in `DONE (PASS`).
    completed_smt_steps: list[int] = []
    pending_smt_by_stream: dict[str, int] = {}
    for raw_ln in output.splitlines():
        m_eng = re.search(r"\b(engine_\d+(?:\.\w+)?):", raw_ln)
        stream = m_eng.group(1) if m_eng else ""
        m_asrt = re.search(r"Checking assertions in step (\d+)", raw_ln)
        if m_asrt:
            if stream in pending_smt_by_stream:
                completed_smt_steps.append(pending_smt_by_stream.pop(stream))
            pending_smt_by_stream[stream] = int(m_asrt.group(1))
            continue
        if stream in pending_smt_by_stream and re.search(
            r"Checking assumptions in step \d+|Status:\s*(?:passed|failed)|BMC failed!|Assert failed",
            raw_ln,
        ):
            completed_smt_steps.append(pending_smt_by_stream.pop(stream))
            continue
        if re.search(r"DONE \(PASS\b", raw_ln) and pending_smt_by_stream:
            completed_smt_steps.extend(pending_smt_by_stream.values())
            pending_smt_by_stream.clear()
    in_progress_bmc_step: Optional[int] = (
        max(pending_smt_by_stream.values()) if pending_smt_by_stream else None
    )

    # ABC bmc3 logs `<frame> + : ...` AFTER finishing that frame, so every matched frame is completed.
    abc_bmc_steps = [int(x) for x in re.findall(r"engine_\d+(?:\.\w+)?:\s+(\d+)\s+\+\s*:", output)]
    bmc_steps = completed_smt_steps + abc_bmc_steps
    pdr_frames = [int(x) for x in re.findall(r"engine_\d+(?:\.\w+)?:\s+(\d+)\s+:\s+\d+", output)]
    induct_steps = [int(x) for x in re.findall(r"Trying induction in step (\d+)", output)]

    # Cover parsing:
    # 1) Prefer SBY's untruncated PASS/FAIL summary file(s) when available (carries full list + src).
    # 2) Otherwise merge SBY's terminal `summary:` (which truncates after ~5 traces) with the full
    #    stream of `yosys-smtbmc` runtime `Reached cover statement in step N at <mod>: <name>` lines
    #    so no cover is dropped and `max_cover_step` is exact even remotely or during live polling.
    covers: list[dict[str, Any]] = []
    seen_covers: set[str] = set()

    def _add_cover(name: str, src: str, step: int) -> None:
        key = normalize_property_name(name)
        if key in seen_covers:
            return
        seen_covers.add(key)
        covers.append({"name": name, "src": src, "step": step})

    if summary_text:
        for m in re.finditer(
            r"reached cover statement\s+(\S+)\s+at\s+(\S+)\s+step\s+(\d+)", summary_text, re.IGNORECASE
        ):
            _add_cover(m.group(1), m.group(2), int(m.group(3)))

    if not covers:
        for m in re.finditer(
            r"reached cover statement\s+(\S+)\s+at\s+(\S+)\s+step\s+(\d+)", output
        ):
            _add_cover(m.group(1), m.group(2), int(m.group(3)))
        for m in re.finditer(
            r"Reached cover statement in step\s+(\d+)\s+at\s+([^:\s]+):\s*(\S+)", output
        ):
            _add_cover(f"{m.group(2)}.{m.group(3)}", "", int(m.group(1)))
        for m in re.finditer(
            r"Reached cover statement\s+(\S+)\s+at\s+(\S+)\s+in step\s+(\d+)", output
        ):
            _add_cover(m.group(1), m.group(2), int(m.group(3)))

    failed_asserts: list[dict[str, Any]] = []
    last_bmc_step: Optional[int] = None
    for raw_ln in output.splitlines():
        m_step = re.search(r"Checking assertions in step (\d+)", raw_ln)
        if m_step:
            last_bmc_step = int(m_step.group(1))
        m_af = re.search(r"Assert failed in\s+(\S+):\s+(\S+)\s+\(([^)]+)\)", raw_ln)
        if m_af:
            entry: dict[str, Any] = {"module": m_af.group(1), "src": m_af.group(2), "cell": m_af.group(3)}
            if last_bmc_step is not None:
                entry["step"] = last_bmc_step
            failed_asserts.append(entry)
    for m in re.finditer(
        r"failed assertion\s+(\S+)\s+at\s+(\S+)\s+step\s+(\d+)", output, re.IGNORECASE
    ):
        failed_asserts.append({"cell": m.group(1), "src": m.group(2), "step": int(m.group(3))})

    induct_failed = status != "PASS" and bool(
        _INDUCTION_FAILURE.search(output) or _INDUCTION_FAILURE.search(summary_text)
    )

    # ABC engines (abc bmc3 / pdr) report a counterexample as a miter frame. SBY then converts
    # the AIGER witness; if post-processing crashes SBY ends in ERROR even though a real
    # failure was found, so keep the output index and frame for recovery / FAIL reporting.
    abc_cex_matches = [
        (int(m.group(1)), int(m.group(2)))
        for m in re.finditer(r"Output (\d+) of miter .* was asserted in frame\s+(\d+)", output)
    ]
    abc_cex = [frame for _, frame in abc_cex_matches]
    abc_cex_output = abc_cex_matches[-1][0] if abc_cex_matches else None

    undriven: list[str] = []
    undriven_details: list[tuple[str, str]] = []
    seen_undriven_pairs: set[tuple[str, str]] = set()
    for m in re.finditer(r"Warning: Wire (\S+?)\.\\?(\S+?)(?: \[\d+\])? is used but has no driver", output):
        mod, wire = m.group(1), m.group(2)
        if wire not in undriven:
            undriven.append(wire)
        if (mod, wire) not in seen_undriven_pairs:
            seen_undriven_pairs.add((mod, wire))
            undriven_details.append((mod, wire))

    assert_steps = [a["step"] for a in failed_asserts if isinstance(a.get("step"), int)]
    if assert_steps:
        cex_step: Optional[int] = min(assert_steps)
    elif abc_cex:
        cex_step = abc_cex[-1]
    elif (status == "FAIL" or failed_asserts) and bmc_steps:
        cex_step = max(bmc_steps)
    else:
        cex_step = None

    return {
        "sby_rc": sby_rc,
        "abc_cex_frame": abc_cex[-1] if abc_cex else None,
        "abc_cex_output": abc_cex_output,
        "cex_step": cex_step,
        "undriven_wires": undriven,
        "undriven_wire_details": undriven_details,
        "status": status,
        "max_bmc_step": max(bmc_steps) if bmc_steps else None,
        "in_progress_bmc_step": in_progress_bmc_step,
        "max_pdr_frame": max(pdr_frames) if pdr_frames else None,
        "max_induct_step": max(induct_steps) if induct_steps else None,
        "induction_failed": induct_failed,
        "covers_reached": covers,
        "max_cover_step": max((c["step"] for c in covers), default=None),
        "failed_assertions": failed_asserts,
    }


_SBY_PREFIX_RE = re.compile(r"^SBY\s+\d+:\d+:\d+\s+\[[^\]]*\]\s+")
_SBY_STEP_RE = re.compile(
    r"(Checking assumptions|Checking assertions|Trying induction|Checking cover reachability|"
    r"Skipping) in step \d+|^engine_\d+(\.\w+)?:\s+\d+\s+[+:]"
)
_SBY_WORKDIR_RE = re.compile(r"(?:[A-Za-z]:)?[\\/][^\s\"'&]*?ai4fpv_[0-9a-z_]+")
_SBY_NOISE_RE = re.compile(r"^(Copy '|Removing directory|Writing '|Moving directory)")
_SBY_KEY_RE = re.compile(
    r"ERROR|Warning|Assert failed|failed assertion|Reached cover|Unreached cover|asserted in frame|"
    r"DONE \(|summary:|Traceback|Error",
)
_TRACEBACK_END_RE = re.compile(r"^(?:engine_\d+(?:\.\w+)?:\s*)?[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)(?::|$)")


def condense_sby_log(
    output: str,
    max_lines: int = 30,
    *,
    failed: bool = False,
    suppress_known_aiw2yw: bool = False,
) -> str:
    """
    Shrink raw SBY output for an LLM context window.

    Drops the per-line `SBY hh:mm:ss [<temp dir>]` prefix and file-copy bookkeeping, collapses
    the per-step progress lines to the last two of each run, reports each undriven wire /
    `$anyseq` bit-group once instead of once per bit, deduplicates identical Warning lines,
    optionally collapses the known `yosys-witness aiw2yw` Python traceback, and returns the
    last `max_lines` lines. For non-PASS runs the ERROR / Warning / assertion lines from
    earlier in the log (excluding duplicates already in the tail) are listed first.
    """
    cleaned: list[str] = []
    step_run: list[str] = []
    seen_undriven: set[str] = set()
    seen_anyseq: set[str] = set()
    seen_warnings: set[str] = set()
    in_aiw2yw_tb = False

    def flush_steps() -> None:
        if len(step_run) > 2:
            cleaned.append(f"... ({len(step_run) - 2} step progress lines omitted)")
        cleaned.extend(step_run[-2:])
        step_run.clear()

    for raw in output.splitlines():
        line = _SBY_PREFIX_RE.sub("", raw.rstrip())
        if not line.strip() or _SBY_NOISE_RE.match(line):
            continue
        line = _SBY_WORKDIR_RE.sub("<work>", line)
        if suppress_known_aiw2yw:
            if not in_aiw2yw_tb and "Traceback (most recent call last):" in line:
                flush_steps()
                in_aiw2yw_tb = True
                cleaned.append("... (known yosys-witness aiw2yw traceback omitted; see warnings)")
                continue
            if in_aiw2yw_tb:
                if _TRACEBACK_END_RE.match(line):
                    in_aiw2yw_tb = False
                    continue
                if (
                    re.match(r"^(?:engine_\d+(?:\.\w+)?:\s*)?\s", line)
                    or "File \"" in line
                    or "aiw2yw" in line
                    or line.startswith("engine_")
                    and ("File " in line or "    " in line)
                ):
                    continue
                in_aiw2yw_tb = False
        m_drv = re.search(r"Wire (\S+?)(?: \[\d+\])? is used but has no driver", line)
        if m_drv:
            if m_drv.group(1) in seen_undriven:
                continue
            seen_undriven.add(m_drv.group(1))
            line = re.sub(r" \[\d+\] is used", " is used", line)
        m_any = re.search(r"Treating undriven bit (\S+?)(?: \[\d+\])? like \$anyseq", line)
        if m_any:
            if m_any.group(1) in seen_anyseq:
                continue
            seen_anyseq.add(m_any.group(1))
            line = re.sub(r" \[\d+\] like \$anyseq", " like $anyseq", line)
        if "Warning:" in line:
            if line in seen_warnings:
                continue
            seen_warnings.add(line)
        if _SBY_STEP_RE.search(line):
            step_run.append(line)
            continue
        flush_steps()
        cleaned.append(line)
    flush_steps()

    n = max(1, int(max_lines))
    tail = cleaned[-n:]
    if not failed or len(cleaned) <= n:
        return "\n".join(tail)
    tail_set = set(tail)
    head_region = cleaned[:-n]
    key: list[str] = []
    for line in head_region:
        if _SBY_KEY_RE.search(line) and line not in key and line not in tail_set:
            key.append(line)
    parts: list[str] = []
    if key:
        parts.append("--- key lines from earlier in the log ---")
        parts.extend(key[:40])
        if len(key) > 40:
            parts.append(f"... ({len(key) - 40} more key lines omitted)")
    parts.append(f"--- last {len(tail)} lines ---")
    parts.extend(tail)
    return "\n".join(parts)


def generate_sby_text(
    files: Sequence[str | Path],
    top: str,
    *,
    aux_files: Optional[Sequence[str | Path]] = None,
    mode: str = "bmc",
    depth: int = 20,
    engine: str = "smtbmc bitwuzla",
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    async2sync: bool = False,
    multiclock: bool = False,
    expect: Optional[str] = None,
    timeout_sec: Optional[int] = None,
    skip: Optional[int] = None,
    write_vcd: bool = True,
    extra_options: Optional[Sequence[str]] = None,
    use_basenames: bool = True,
    resolve_local_engine: bool = True,
    config: FPVConfig = DEFAULT_CONFIG,
) -> tuple[str, str]:
    """Generate a clean SymbiYosys .sby specification text. Returns (resolved_frontend, sby_text)."""
    if mode not in ("bmc", "prove", "cover", "live"):
        raise ValueError(f"Unsupported SBY mode: {mode}")
    if skip is not None and mode not in ("bmc", "cover"):
        raise ValueError("`skip` is only supported by SBY in bmc and cover modes.")
    managed = {"mode", "depth", "multiclock", "expect", "timeout", "skip", "vcd"}
    for opt in extra_options or ():
        key = opt.split()[0] if opt.split() else ""
        if not key or "\n" in opt or "[" in opt:
            raise ValueError(f"Invalid extra SBY option line: {opt!r}")
        if key in managed:
            raise ValueError(f"SBY option '{key}' has a dedicated parameter; do not pass it in extra_options.")

    resolved_fe, read_lines = build_read_commands(
        files,
        top=top,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        formal=True,
        use_basenames=use_basenames,
        config=config,
    )

    options_lines = [f"mode {mode}", f"depth {int(depth)}"]
    if multiclock:
        options_lines.append("multiclock on")
    if expect:
        options_lines.append(f"expect {expect}")
    if timeout_sec:
        options_lines.append(f"timeout {int(timeout_sec)}")
    if skip is not None:
        options_lines.append(f"skip {int(skip)}")
    if not write_vcd:
        options_lines.append("vcd off")
    options_lines.extend(str(o).strip() for o in (extra_options or ()))

    script_lines = list(read_lines)
    script_lines.extend(build_probe_keep_commands(top, probes=probes, post_mem_probes=post_mem_probes))
    script_lines.append(f"prep -top {top}")

    pre_probes, post_probes = build_probe_and_cutpoint_commands(
        top, probes=probes, post_mem_probes=post_mem_probes, cutpoints=cutpoints
    )
    if pre_probes or post_probes or async2sync:
        script_lines.append("flatten")
        script_lines.extend(pre_probes)
        if async2sync:
            script_lines.append("async2sync")
        if post_probes:
            script_lines.append("opt -fast")
            script_lines.append("memory_map")
            script_lines.extend(post_probes)

    all_sby_files = list(files) + list(aux_files or [])
    seen_f: set[str] = set()
    file_lines: list[str] = []
    for f in all_sby_files:
        entry = to_posix_path(f) if not use_basenames else Path(f).name
        if entry not in seen_f:
            seen_f.add(entry)
            file_lines.append(entry)

    eff_engine = config.resolve_smt_engine(engine) if resolve_local_engine else engine
    sby_text = (
        "[options]\n"
        + "\n".join(options_lines)
        + "\n\n[engines]\n"
        + eff_engine
        + "\n\n[script]\n"
        + "\n".join(script_lines)
        + "\n\n[files]\n"
        + "\n".join(file_lines)
        + "\n"
    )
    return resolved_fe, sby_text


def _ensure_vcd_timescale(vcd_path: Path, timescale: str = "1ns") -> bool:
    """
    Ensure a VCD file declares `$timescale` before its first `$scope`/`$var`/`$enddefinitions`.

    `yosys sim -vcd` omits `$timescale`, which GTKWave tolerates but strict simulators such as
    QuestaSim `vcd2wlf` reject with: `FATAL: scope encountered but timescale has not been set`.
    Streams the remainder of the file so multi-MB traces stay low-memory; returns True if patched.
    """
    if not vcd_path.is_file():
        return False
    prefix_lines: list[bytes] = []
    insert_before: Optional[bytes] = None
    with vcd_path.open("rb") as fh:
        for _ in range(128):
            line = fh.readline()
            if not line:
                break
            stripped = line.lstrip()
            if stripped.startswith(b"$timescale"):
                return False
            if stripped.startswith((b"$scope", b"$var", b"$enddefinitions")):
                insert_before = line
                rest_pos = fh.tell()
                break
            prefix_lines.append(line)
        else:
            return False
    if insert_before is None:
        return False

    tmp_path = vcd_path.with_suffix(vcd_path.suffix + ".ts_tmp")
    try:
        with vcd_path.open("rb") as src, tmp_path.open("wb") as dst:
            for pl in prefix_lines:
                dst.write(pl)
            dst.write(f"$timescale {timescale} $end\n".encode("ascii"))
            dst.write(insert_before)
            src.seek(rest_pos)
            shutil.copyfileobj(src, dst, length=256 * 1024)
        tmp_path.replace(vcd_path)
        return True
    finally:
        tmp_path.unlink(missing_ok=True)


def _replay_yw_traces(
    out_dir: Path,
    top: str,
    *,
    config: FPVConfig = DEFAULT_CONFIG,
    control: Optional[RunControl] = None,
) -> list[str]:
    """
    Replay any `.yw` witness files under `out_dir` into `.vcd` traces via `yosys sim`.

    `yosys-smtbmc` writes `.vcd` by querying the SMT solver for every internal net on every cycle
    (minutes on wide designs), while `.yw` only queries inputs/init state (<1s) and `yosys sim`
    reconstructs the full VCD in well under a second.
    """
    yw_files = sorted(out_dir.rglob("*.yw"))
    if not yw_files:
        return []
    il_path = out_dir / "model" / "design_prep.il"
    if not il_path.exists():
        il_path = out_dir / "model" / "design.il"
    if not il_path.exists():
        return ["Fast VCD replay skipped: SBY model RTLIL (design_prep.il) was not found."]

    replay_warnings: list[str] = []
    yosys = config.tool_path("yosys")
    il_arg = to_posix_path(il_path)
    for yw in yw_files:
        vcd = yw.with_suffix(".vcd")
        if vcd.exists():
            continue
        script = f"read_rtlil {il_arg}; sim -r {to_posix_path(yw)} -vcd {to_posix_path(vcd)} {top}"
        sr = run_command(
            [yosys, "-q", "-p", script],
            cwd=out_dir.parent,
            timeout_sec=120,
            config=config,
            control=control,
        )
        if sr.returncode != 0 or not vcd.exists():
            err = (sr.stderr or sr.stdout).strip().splitlines()
            detail = err[-1] if err else f"rc={sr.returncode}"
            replay_warnings.append(f"Fast VCD replay failed for {yw.name} ({detail}); no VCD generated for it.")
        else:
            _ensure_vcd_timescale(vcd)
    return replay_warnings


def _prepare_witness_env(workdir: Path, config: FPVConfig) -> dict[str, str]:
    """
    Stage a thin `WITNESS` wrapper in `workdir` so SBY's `yosys-witness aiw2yw` calls fall back
    to our fixed stdlib converter when upstream crashes on unmapped AIGER inputs.
    """
    script_path = Path(witness_wrapper.__file__).resolve()
    real_witness = config.tool_path("yosys-witness")
    if os.name == "nt":
        launcher = workdir / "_aiw_witness.cmd"
        launcher.write_text(
            f'@echo off\r\n"{sys.executable}" "{script_path}" %*\r\n',
            encoding="utf-8",
        )
        witness_val = f'"{launcher}"'
    else:
        launcher = workdir / "_aiw_witness.sh"
        launcher.write_text(
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script_path))} \"$@\"\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        witness_val = shlex.quote(str(launcher))
    return {"WITNESS": witness_val, "AI4FPV_REAL_WITNESS": real_witness}


def _lookup_jny_prop_src(design_json: Path, raw_path: Any) -> str:
    """Best-effort `src` lookup for a `.ywa` assertion path from SBY's `model/design.json` (write_jny)."""
    if not design_json.is_file():
        return ""
    if isinstance(raw_path, dict):
        parts = raw_path.get("path") or []
    elif isinstance(raw_path, list):
        parts = raw_path
    else:
        return ""
    norm_parts = [str(p).lstrip("\\") for p in parts if str(p)]
    if not norm_parts:
        return ""
    try:
        data = json.loads(design_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    modules = data.get("modules")
    if not isinstance(modules, list):
        return ""

    by_name: dict[str, dict[str, Any]] = {}
    top_mod: Optional[dict[str, Any]] = None
    for mod in modules:
        if not isinstance(mod, dict):
            continue
        mname = str(mod.get("name") or "").lstrip("\\")
        by_name[mname] = mod
        if (mod.get("attributes") or {}).get("top"):
            top_mod = mod

    def _find_cell(mod: dict[str, Any], target: str, *, prop_only: bool) -> Optional[tuple[str, dict[str, Any]]]:
        for sort in mod.get("cell_sorts") or []:
            ctype = str(sort.get("type") or "")
            if prop_only and ctype not in ("$assert", "$check"):
                continue
            for cell in sort.get("cells") or []:
                cname = str(cell.get("name") or "").lstrip("\\")
                attrs = cell.get("attributes") or {}
                hdl = str(attrs.get("hdlname") or "").lstrip("\\")
                if cname == target or hdl == target:
                    return ctype, cell
        return None

    cur = top_mod
    if cur is not None:
        for seg in norm_parts[:-1]:
            found = _find_cell(cur, seg, prop_only=False)
            if not found:
                cur = None
                break
            cur = by_name.get(found[0].lstrip("\\"))
            if cur is None:
                break
        if cur is not None:
            leaf = _find_cell(cur, norm_parts[-1], prop_only=True)
            if leaf is not None:
                return str((leaf[1].get("attributes") or {}).get("src") or "")

    # Fallback: unique leaf match across all modules (handles flattened/renamed paths)
    matches: list[str] = []
    for mod in modules:
        if not isinstance(mod, dict):
            continue
        leaf = _find_cell(mod, norm_parts[-1], prop_only=True)
        if leaf is not None:
            src = str((leaf[1].get("attributes") or {}).get("src") or "")
            if src:
                matches.append(src)
    return matches[0] if len(set(matches)) == 1 else ""


def _recover_abc_cex(
    trace_root: Optional[Path],
    *,
    abc_cex_output: Optional[int],
    abc_cex_frame: int,
    keep_traces: bool,
    config: FPVConfig = DEFAULT_CONFIG,
    control: Optional[RunControl] = None,
) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """
    Recover a verified VCD trace and failing assertion after an ABC engine found a counterexample
    but SBY's `aigsmt` post-processing failed (e.g. `ValueError: Yosys witness signal mismatch`).

    1. Replays any produced `.yw` witness via `yosys sim -hdlname -summary` and keeps the VCD ONLY
       when `summary.json` confirms an `$assert` failed with no earlier `$assume` violation.
    2. If no assertion name was recovered from replay, looks up `abc_cex_output` in
       `model/design_aiger.ywa` (plus `model/design.json` for `src`).
    """
    recovered_vcd = False
    recovered_asserts: list[dict[str, Any]] = []
    notes: list[str] = []
    if trace_root is None or not trace_root.exists():
        return recovered_vcd, recovered_asserts, notes

    if keep_traces:
        by_engine: dict[Path, list[Path]] = {}
        for yw in sorted(trace_root.rglob("*.yw")):
            if yw.is_file():
                by_engine.setdefault(yw.parent, []).append(yw)

        yosys = config.tool_path("yosys")
        for eng_dir, yws in by_engine.items():
            if any(eng_dir.glob("*.vcd")):
                continue
            yw = next((p for p in yws if p.name == "trace_aiw.yw"), yws[0])
            task_dir = eng_dir.parent
            il_path = task_dir / "model" / "design_prep.il"
            if not il_path.exists():
                il_path = task_dir / "model" / "design.il"
            if not il_path.exists():
                continue

            vcd = eng_dir / ("trace.vcd" if yw.stem.endswith("_aiw") else f"{yw.stem}.vcd")
            summary_json = vcd.with_suffix(".json")
            script = (
                f"read_rtlil {to_posix_path(il_path)}; "
                f"sim -hdlname -summary {to_posix_path(summary_json)} "
                f"-r {to_posix_path(yw)} -vcd {to_posix_path(vcd)}"
            )
            sr = run_command(
                [yosys, "-q", "-p", script],
                cwd=task_dir.parent,
                timeout_sec=120,
                config=config,
                control=control,
            )
            if sr.returncode != 0 or not vcd.is_file() or not summary_json.is_file():
                vcd.unlink(missing_ok=True)
                summary_json.unlink(missing_ok=True)
                err = (sr.stderr or sr.stdout).strip().splitlines()
                detail = err[-1] if err else f"rc={sr.returncode}"
                notes.append(f"Witness fallback replay via yosys sim failed ({detail}).")
                continue

            ok_sim, sim_asserts, reject_reason = witness_wrapper.verify_sim_summary(
                summary_json, fallback_step=abc_cex_frame
            )
            if not ok_sim:
                vcd.unlink(missing_ok=True)
                summary_json.unlink(missing_ok=True)
                if reject_reason:
                    notes.append(reject_reason)
                continue

            _ensure_vcd_timescale(vcd)
            recovered_vcd = True
            recovered_asserts.extend(sim_asserts)

    if not recovered_asserts and abc_cex_output is not None:
        for ywa_path in sorted(trace_root.rglob("design_aiger.ywa")):
            try:
                ywa = json.loads(ywa_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            asserts = ywa.get("asserts") or []
            if 0 <= abc_cex_output < len(asserts):
                raw_prop = asserts[abc_cex_output]
                prop_name = _normalize_ywa_assert_name(raw_prop)
                prop_src = _lookup_jny_prop_src(ywa_path.parent / "design.json", raw_prop)
                recovered_asserts.append(
                    {"cell": prop_name, "src": prop_src, "step": abc_cex_frame}
                )
                break

    return recovered_vcd, recovered_asserts, notes


def _build_remote_sby_script(*, fast_vcd: bool, top: str, keep_traces: bool = True) -> str:
    # Always stage the pure-stdlib witness wrapper via WITNESS so upstream `yosys-witness aiw2yw`
    # crashes on unmapped AIGER inputs recover automatically on the remote Linux host too.
    witness_setup = (
        "export AI4FPV_REAL_WITNESS=\"${WITNESS:-$(command -v yosys-witness 2>/dev/null || echo yosys-witness)}\"; "
        "if [ -f _aiw_witness.py ]; then "
        "  printf '#!/bin/sh\\nexec python3 \"%s/_aiw_witness.py\" \"$@\"\\n' \"$PWD\" > _aiw_witness.sh; "
        "  chmod +x _aiw_witness.sh; "
        "  export WITNESS=\"$PWD/_aiw_witness.sh\"; "
        "fi; "
    )
    if fast_vcd:
        q_top = shlex.quote(top)
        return (
            witness_setup
            + "sby -f -d sby_out job.sby; rc=$?; "
            + "il=sby_out/model/design_prep.il; [ -f \"$il\" ] || il=sby_out/model/design.il; "
            + "if [ -f \"$il\" ]; then "
            + "  for yw in sby_out/engine_*/*.yw; do "
            + "    [ -f \"$yw\" ] || continue; "
            + "    vcd=\"${yw%.yw}.vcd\"; "
            + "    [ -f \"$vcd\" ] && continue; "
            + f"    yosys -q -p \"read_rtlil $il; sim -r $yw -vcd $vcd {q_top}\" || true; "
            + "  done; "
            + "fi; "
            + "exit $rc"
        )
    if not keep_traces:
        return witness_setup + "sby -f -d sby_out job.sby"
    # If SBY fails during aigsmt post-processing after writing trace_aiw.yw, try verified yosys sim replay.
    return (
        witness_setup
        + "sby -f -d sby_out job.sby; rc=$?; "
        + "if [ $rc -ne 0 ]; then "
        + "  il=sby_out/model/design_prep.il; [ -f \"$il\" ] || il=sby_out/model/design.il; "
        + "  if [ -f \"$il\" ] && [ -f _aiw_witness.py ]; then "
        + "    for yw in sby_out/engine_*/trace_aiw.yw; do "
        + "      [ -f \"$yw\" ] || continue; "
        + "      d=$(dirname \"$yw\"); vcd=\"$d/trace.vcd\"; sj=\"$d/trace.json\"; "
        + "      [ -f \"$vcd\" ] && continue; "
        + "      if yosys -q -p \"read_rtlil $il; sim -hdlname -summary $sj -r $yw -vcd $vcd\" "
        + "&& python3 _aiw_witness.py --verify-sim-summary \"$sj\"; then :; else rm -f \"$vcd\" \"$sj\"; fi; "
        + "    done; "
        + "  fi; "
        + "fi; "
        + "exit $rc"
    )


def run_sby(
    *,
    sby_file: Optional[str | Path] = None,
    task: Optional[str] = None,
    files: Optional[Sequence[str | Path]] = None,
    aux_files: Optional[Sequence[str | Path]] = None,
    top: Optional[str] = None,
    mode: str = "bmc",
    depth: int = 20,
    engine: str = "smtbmc bitwuzla",
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    async2sync: bool = False,
    multiclock: bool = False,
    expect: Optional[str] = None,
    required_min_depth: Optional[int] = None,
    timeout_sec: int = 300,
    target: str = "local",
    ssh_host: Optional[str] = None,
    keep_traces: bool = True,
    skip: Optional[int] = None,
    extra_options: Optional[Sequence[str]] = None,
    strict_probes: bool = True,
    log_lines: int = 30,
    control: Optional[RunControl] = None,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Execute an SBY formal verification job either from an existing .sby file or from
    structured parameters. Runs in an isolated workspace with hard process-tree timeout.

    `skip` (bmc/cover only) and `extra_options` add lines to the generated `[options]` section.
    For single-clock declarative `smtbmc` runs with `keep_traces=True`, SBY runs with `vcd off`
    (emitting `.yw` in <1s) and `yosys sim` replays the `.yw` witness into `.vcd`, avoiding
    `yosys-smtbmc`'s slow per-net SMT model-evaluation VCD loop.
    """
    if not sby_file and (not files or not top):
        raise ValueError("Provide either sby_file OR both files and top.")
    if sby_file and (skip is not None or extra_options):
        raise ValueError("`skip` / `extra_options` only apply to declarative runs; edit the .sby file instead.")

    workdir = create_isolated_workdir("ai4fpv_sby_")
    if control is not None:
        control.workdir = workdir
    stage_notes: list[str] = []
    replay_notes: list[str] = []
    retain = False
    try:
        resolved_fe = frontend
        eff_mode = mode
        declared_expect: Optional[str] = expect
        expect_known = True
        eff_depth: Optional[int] = depth
        eff_engine = config.resolve_smt_engine(engine) if target == "local" else engine
        trace_root: Optional[Path] = None
        witness_env = _prepare_witness_env(workdir, config) if target == "local" else None
        if sby_file:
            src_sby = Path(sby_file).resolve()
            if not src_sby.exists():
                raise FileNotFoundError(f"SBY file not found: {src_sby}")
            if target == "testhost":
                raise ValueError(
                    "For remote 'testhost' execution, pass structured files+top so the minimal bundle can be shipped cleanly."
                )
            # Stage .sby into workdir with absolute [files] paths so cwd and out_dir share the same drive on Windows
            staged_sby, declared_tasks, task_opts = _stage_existing_sby(src_sby, workdir)
            executed_sby_text = staged_sby.read_text(encoding="utf-8", errors="replace")
            base_opts = task_opts.get("", {})
            active_task = task or (declared_tasks[0] if len(declared_tasks) == 1 else "")
            sel_opts = {**base_opts, **task_opts.get(active_task, {})}
            eff_mode = sel_opts.get("mode", task or "sby_file")
            eff_depth = sel_opts.get("depth")
            declared_expect = sel_opts.get("expect")
            # Several tasks run in one go print several DONE lines; no single expectation applies.
            expect_known = bool(task) or len(declared_tasks) <= 1

            out_dir = workdir / "sby_out"
            if task:
                cmd = [config.tool_path("sby"), "-f", "-d", str(out_dir), str(staged_sby), task]
                trace_root = out_dir
            elif len(declared_tasks) > 1:
                # Multi-task .sby without a specific task requires --prefix instead of -d
                prefix_dir = workdir / "sby_tasks"
                prefix_dir.mkdir(parents=True, exist_ok=True)
                cmd = [config.tool_path("sby"), "-f", "--prefix", str(prefix_dir / "t"), str(staged_sby)]
                trace_root = prefix_dir
            else:
                cmd = [config.tool_path("sby"), "-f", "-d", str(out_dir), str(staged_sby)]
                trace_root = out_dir
            res = run_command(
                cmd,
                cwd=workdir,
                timeout_sec=timeout_sec,
                config=config,
                env_extra=witness_env,
                control=control,
            )
            traces = _collect_traces(trace_root)
            summary_text = _collect_summary_text(trace_root)
        else:
            hdl_local, aux_local, file_map = _stage_files_unique(files or [], aux_files, workdir, stage_notes)
            use_fast_vcd = bool(
                keep_traces and not multiclock and eff_engine.strip().startswith("smtbmc") and top
            )

            resolved_fe, sby_text = generate_sby_text(
                hdl_local,
                top=top or "",
                aux_files=aux_local,
                mode=mode,
                depth=depth,
                engine=engine,
                frontend=frontend,
                defines=defines,
                include_dirs=include_dirs,
                params=params,
                probes=probes,
                post_mem_probes=post_mem_probes,
                cutpoints=cutpoints,
                async2sync=async2sync,
                multiclock=multiclock,
                expect=expect,
                timeout_sec=timeout_sec,
                skip=skip,
                write_vcd=(keep_traces and not use_fast_vcd),
                extra_options=extra_options,
                use_basenames=True,
                resolve_local_engine=(target == "local"),
                config=config,
            )
            gen_sby = workdir / "job.sby"
            gen_sby.write_text(sby_text, encoding="utf-8")
            executed_sby_text = sby_text
            file_map["job.sby"] = gen_sby

            if target == "testhost":
                file_map["_aiw_witness.py"] = Path(witness_wrapper.__file__).resolve()
                remote_res = run_remote_bundle(
                    file_map,
                    _build_remote_sby_script(
                        fast_vcd=use_fast_vcd, top=top or "", keep_traces=keep_traces
                    ),
                    ssh_host=ssh_host,
                    timeout_sec=timeout_sec,
                    fetch_vcds=keep_traces,
                    control=control,
                    config=config,
                )
                res = remote_res.run
                traces = remote_res.fetched_traces
                summary_text = ""
            else:
                out_dir = workdir / "sby_out"
                trace_root = out_dir
                cmd = [config.tool_path("sby"), "-f", "-d", str(out_dir), str(gen_sby)]
                res = run_command(
                    cmd,
                    cwd=workdir,
                    timeout_sec=timeout_sec,
                    config=config,
                    env_extra=witness_env,
                    control=control,
                )
                if use_fast_vcd and not res.timed_out and not (control is not None and control.cancelled):
                    replay_notes.extend(_replay_yw_traces(out_dir, top or "", config=config, control=control))
                traces = _collect_traces(out_dir)
                summary_text = _collect_summary_text(out_dir)

        parsed = _parse_sby_output(res.combined_output, summary_text=summary_text)
        warnings: list[str] = list(stage_notes) + list(replay_notes)
        abc_aiw2yw_crash = False
        abc_postproc_error = False
        if res.timed_out:
            parsed["status"] = "TIMEOUT"
        elif control is not None and control.cancelled:
            parsed["status"] = "CANCELLED"
        elif parsed["status"] == "ERROR" and parsed["abc_cex_frame"] is not None:
            # A real counterexample was found; only SBY's witness post-processing failed
            # (e.g. `aigsmt` signal mismatch on undriven internal nets, or an unrecoverable witness crash).
            parsed["status"] = "FAIL"
            abc_postproc_error = True
            abc_aiw2yw_crash = "aiw2yw" in res.combined_output and "AssertionError" in res.combined_output
            recovered_vcd = False
            rec_asserts: list[dict[str, Any]] = []
            rec_notes: list[str] = []
            if trace_root is not None:
                recovered_vcd, rec_asserts, rec_notes = _recover_abc_cex(
                    trace_root,
                    abc_cex_output=parsed.get("abc_cex_output"),
                    abc_cex_frame=parsed["abc_cex_frame"],
                    keep_traces=keep_traces,
                    config=config,
                    control=control,
                )
                if recovered_vcd:
                    traces = _collect_traces(trace_root)
            if rec_asserts and not parsed["failed_assertions"]:
                parsed["failed_assertions"] = rec_asserts
                rec_steps = [a["step"] for a in rec_asserts if isinstance(a.get("step"), int)]
                if rec_steps:
                    parsed["cex_step"] = min(rec_steps)

            if traces:
                warnings.append(
                    f"The ABC engine found a counterexample at frame {parsed['abc_cex_frame']}; SBY's `aigsmt` "
                    "post-processing failed, so AI4FPV recovered and verified the VCD trace and failing assertion "
                    "via `yosys sim`."
                )
            else:
                detail = (" " + " ".join(rec_notes)) if rec_notes else ""
                if parsed["failed_assertions"]:
                    names = ", ".join(a.get("cell", "?") for a in parsed["failed_assertions"])
                    assert_info = f" Failing assertion from AIGER map: {names}."
                else:
                    assert_info = " No failing-assertion name could be recovered."
                warnings.append(
                    f"The ABC engine found a counterexample at frame {parsed['abc_cex_frame']}, but SBY failed "
                    f"during witness post-processing, so no VCD trace is available.{assert_info}{detail} "
                    "The counterexample itself is valid for the checked model. "
                    f"Re-run with engine='smtbmc bitwuzla' and depth={parsed['abc_cex_frame'] + 2} to obtain the waveform."
                )

        elif (
            parsed["status"] == "FAIL"
            and parsed["abc_cex_frame"] is not None
            and not parsed["failed_assertions"]
            and expect_known
            and trace_root is not None
        ):
            # With VCD output disabled, even a normal ABC failure may only name an output index.
            _, parsed["failed_assertions"], _ = _recover_abc_cex(
                trace_root, abc_cex_output=parsed["abc_cex_output"],
                abc_cex_frame=parsed["abc_cex_frame"], keep_traces=False,
            )

        # `status` is always what the engines found. Whether that is the outcome the task asked
        # for (`expect fail` reachability checks end in FAIL on success) is reported separately,
        # from SBY's own exit code, so a caller never has to guess from `status` alone.
        expected_status = (declared_expect or "pass").lower()
        expectation_met: Optional[bool] = None
        if expect_known and parsed["status"] not in ("TIMEOUT", "CANCELLED"):
            if abc_postproc_error:
                expectation_met = "fail" in expected_status.split()
            elif parsed["sby_rc"] is not None:
                expectation_met = parsed["sby_rc"] == 0
        status_note: Optional[str] = None
        if expectation_met and parsed["status"] != "PASS":
            rc_note = (
                "recovered after SBY witness post-processing error"
                if abc_postproc_error
                else "SBY exit code 0"
            )
            status_note = (
                f"{parsed['status']} is the outcome this task declared with `expect {expected_status}` "
                f"({rc_note}): the check succeeded. It is not an unexpected failure."
            )
        elif expectation_met is False and parsed["status"] == "PASS":
            status_note = (
                f"PASS, but the task declared `expect {expected_status}` (SBY exit code "
                f"{parsed['sby_rc']}): the expected failure / reachability did NOT occur."
            )

        bound = {k.split("[")[0].strip() for k in {**(probes or {}), **(post_mem_probes or {})}}
        top_unbound: list[str] = []
        dut_undriven: list[str] = []
        for mod, wire in parsed["undriven_wire_details"]:
            if wire in bound:
                continue
            is_top_wire = (mod == top and "." not in wire) if top else ("." not in wire)
            if is_top_wire:
                if wire not in top_unbound:
                    top_unbound.append(wire)
            else:
                label = f"{mod}.{wire}" if (top and mod != top and not wire.startswith(mod + ".")) else wire
                if label not in dut_undriven:
                    dut_undriven.append(label)

        strict_probe_error: Optional[str] = None
        if top_unbound:
            if strict_probes and parsed["status"] not in ("TIMEOUT", "CANCELLED"):
                parsed["status"] = "ERROR"
                expectation_met = False
                strict_probe_error = (
                    f"Top-level harness wire(s) {top_unbound} have no driver and are not bound by "
                    "`probes` / `post_mem_probes` (strict_probes=True). Bind them in `probes`, declare "
                    "intentional free inputs as top-level `input` ports (or `$anyseq`), or pass `strict_probes=False`."
                )
                warnings.append(strict_probe_error)
            else:
                warnings.append(
                    f"Top-level harness wire(s) {top_unbound} have no driver and are not bound by "
                    "`probes` / `post_mem_probes`. Formal treats them as FREE inputs that may change every cycle, "
                    "which can produce false failures or vacuous passes. Bind every declared probe wire."
                )
        if dut_undriven:
            warnings.append(
                f"Internal DUT undriven wire(s)/output(s) reported by Yosys (not top-level harness probes): "
                f"{dut_undriven}."
            )

        # Retain only lightweight VCD traces in a dedicated small dir; remove bulky solver artifacts
        final_traces: list[str] = []
        trace_dir: Optional[Path] = None
        if keep_traces and traces:
            if target == "testhost":
                final_traces = traces
                trace_dir = Path(traces[0]).parent
                for t in final_traces:
                    _ensure_vcd_timescale(Path(t))
            else:
                trace_dir = retain_artifact_dir(create_isolated_workdir("ai4fpv_cex_"))
                for t in traces:
                    src_t = Path(t)
                    dst_t = trace_dir / src_t.name
                    shutil.copy2(src_t, dst_t)
                    _ensure_vcd_timescale(dst_t)
                    final_traces.append(str(dst_t))

        # For any non-PASS run with keep_traces=True (local or remote), save full raw log next to traces.
        log_file: Optional[str] = None
        if keep_traces and parsed["status"] != "PASS":
            if trace_dir is None:
                trace_dir = retain_artifact_dir(create_isolated_workdir("ai4fpv_cex_"))
            try:
                log_path = trace_dir / "sby_full.log"
                log_path.write_text(res.combined_output, encoding="utf-8", errors="replace")
                log_file = str(log_path)
            except OSError:
                log_file = None

        if (
            eff_mode == "bmc"
            and required_min_depth is not None
            and parsed["status"] == "PASS"
            and eff_depth is not None
            and eff_depth <= required_min_depth
        ):
            warnings.append(
                f"BMC depth ({eff_depth}, max checked step {eff_depth - 1}) does not exceed required_min_depth/max_cover_step "
                f"({required_min_depth}); assertions may pass vacuously before cover fires. Use depth >= {required_min_depth + 1}."
            )
        if eff_mode == "cover" and parsed["status"] == "PASS" and not parsed["covers_reached"]:
            warnings.append("Cover mode returned PASS but no cover step line was parsed; verify cover statements exist.")

        log_tail = condense_sby_log(
            res.combined_output,
            log_lines,
            failed=parsed["status"] != "PASS",
            suppress_known_aiw2yw=abc_aiw2yw_crash,
        )
        sby_sha = hashlib.sha256(executed_sby_text.encode("utf-8")).hexdigest()[:16]
        out: dict[str, Any] = {
            "cex_step": parsed["cex_step"],
            "log_file": log_file,
            "status": parsed["status"],
            "expected_status": expected_status,
            "expectation_met": expectation_met,
            "status_note": status_note,
            "target": target,
            "frontend": resolved_fe,
            "mode": eff_mode,
            "depth": eff_depth,
            "engine": eff_engine if not sby_file else "from_sby",
            "elapsed_sec": res.elapsed_sec,
            "timed_out": res.timed_out,
            "max_bmc_step": parsed["max_bmc_step"],
            "max_pdr_frame": parsed["max_pdr_frame"],
            "max_induct_step": parsed["max_induct_step"],
            "induction_failed": parsed["induction_failed"],
            "covers_reached": parsed["covers_reached"],
            "max_cover_step": parsed["max_cover_step"],
            "failed_assertions": parsed["failed_assertions"],
            "trace_files": final_traces,
            "warnings": warnings,
            "generated_sby_sha": sby_sha,
            "generated_sby": executed_sby_text,
            "log_tail": log_tail,
        }
        if parsed["in_progress_bmc_step"] is not None:
            out["in_progress_bmc_step"] = parsed["in_progress_bmc_step"]
        if strict_probe_error:
            out["error"] = strict_probe_error
        return out
    finally:
        if not retain:
            cleanup_workdir(workdir)


def _collect_traces(out_dir: Path) -> list[str]:
    if not out_dir.exists():
        return []
    found = sorted(out_dir.rglob("*.vcd"))
    return [str(p) for p in found if p.is_file() and p.stat().st_size <= 25 * 1024 * 1024]


def _normalize_ywa_assert_name(meta: Any) -> str:
    if isinstance(meta, dict):
        path_parts = meta.get("path", [])
        return ".".join(str(x).lstrip("\\") for x in path_parts) if isinstance(path_parts, list) else str(meta)
    if isinstance(meta, list):
        return ".".join(str(x).lstrip("\\") for x in meta)
    return str(meta).lstrip("\\")


def _load_assert_sources(props_json: Path) -> dict[str, str]:
    """
    Map assertion cell name -> `file:line` from the `write_json -selected` side table.
    Purely informational: any problem reading it yields an empty map, never a failed proof.
    """
    try:
        data = json.loads(props_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, str] = {}
    for mod in (data.get("modules") or {}).values():
        for cell_name, cell in (mod.get("cells") or {}).items():
            src = str((cell.get("attributes") or {}).get("src") or "")
            # "file.sv:12.5-12.40" (optionally several, "|"-separated) -> "file.sv:12"
            m = re.match(r"(.+?):(\d+)", src.split("|")[0].strip())
            if m:
                out[cell_name.lstrip("\\")] = f"{Path(m.group(1)).name}:{m.group(2)}"
    return out


_PROVED_VERDICTS = ("PROVED", "TRIVIAL_PROVED")
_OPEN_VERDICTS = ("TIMEOUT", "UNDECIDED")
# Rounds of "assume what is proved, retry what is open". Each round costs up to one more
# per-property timeout for every open property, so the number is kept small.
_MAX_CHAIN_ROUNDS = 3


def _write_chained_aiger(src: Path, dst: Path, proved: Sequence[int]) -> Optional[str]:
    """
    Copy the binary AIGER model `src` to `dst`, adding each bad-state property listed in `proved`
    as an invariant constraint (the negated bad literal is appended to the constraint section).
    The bad-state section is left as it is, so property index k means the same in both files.

    This is sound only for properties that hold in every reachable state: such a constraint removes
    no reachable behaviour. The caller must pass unbounded proofs only.
    Returns None on success, otherwise the reason the file could not be rewritten.
    """
    data = src.read_bytes()
    end = data.find(b"\n")
    fields = data[:end].decode("ascii", errors="replace").split() if end > 0 else []
    if not fields or fields[0] != "aig" or len(fields) < 6:
        return "not a binary AIGER file"
    try:
        nums = [int(x) for x in fields[1:]]
    except ValueError:
        return "unreadable AIGER header"
    nums += [0] * (9 - len(nums))
    m, i, l, o, a, b, c, j, f = nums[:9]
    if j or f:
        return "the model has justice or fairness sections"
    pos = end + 1
    lines: list[bytes] = []
    for _ in range(l + o + b + c):
        nxt = data.find(b"\n", pos)
        if nxt < 0:
            return "truncated AIGER file"
        lines.append(data[pos:nxt])
        pos = nxt + 1
    bad = lines[l + o : l + o + b]
    extra: list[bytes] = []
    for k in proved:
        if not 0 <= k < b:
            return f"property index {k} is outside the {b} bad-state properties of the model"
        try:
            extra.append(str(int(bad[k]) ^ 1).encode("ascii"))
        except ValueError:
            return "unreadable bad-state literal"
    head = f"aig {m} {i} {l} {o} {a} {b} {c + len(extra)}".encode("ascii")
    dst.write_bytes(b"\n".join([head, *lines, *extra]) + b"\n" + data[pos:])
    return None


def _run_abc_property(
    target_aig: Path,
    idx: int,
    subcmd: str,
    cwd: Path,
    timeout_sec: int,
    config: FPVConfig,
) -> tuple[str, float, Optional[int], Optional[int]]:
    abc_cmd = (
        f"read_aiger {to_posix_path(target_aig)}; "
        f"cone -O {idx} -R 1; scleanup; print_stats; {subcmd}"
    )
    t0 = time.monotonic()
    r = run_command(
        [config.tool_path("yosys-abc"), "-c", abc_cmd],
        cwd=cwd,
        timeout_sec=timeout_sec,
        config=config,
    )
    out = r.combined_output
    elapsed = round(time.monotonic() - t0, 3)

    frames = re.findall(r"^\s*(\d+)\s*:", out, re.MULTILINE)
    last_frame = int(frames[-1]) if frames else None
    cex_frame_m = re.search(r"Output \d+ of miter .* was asserted in frame (\d+)", out)
    cex_frame = int(cex_frame_m.group(1)) if cex_frame_m else None

    if r.timed_out:
        verdict = "TIMEOUT"
    elif re.search(r"Property proved|Networks are equivalent", out):
        verdict = "PROVED"
    elif re.search(r"Output .* was asserted|Property DISPROVED|Networks are not equivalent", out):
        verdict = "DISPROVED"
    elif re.search(r"lat\s*=\s*0\s+and\s*=\s*0", out) or "Does not work for combinational networks" in out:
        # Combinational or constant-simplified cone: confirm via ABC `sat` so a constant-1
        # bad state is never misclassified as TRIVIAL_PROVED.
        sat_cmd = (
            f"read_aiger {to_posix_path(target_aig)}; "
            f"cone -O {idx} -R 1; scleanup; sat"
        )
        r_sat = run_command(
            [config.tool_path("yosys-abc"), "-c", sat_cmd],
            cwd=cwd,
            timeout_sec=min(timeout_sec, 60),
            config=config,
        )
        sat_out = r_sat.combined_output
        if "UNSATISFIABLE" in sat_out:
            verdict = "TRIVIAL_PROVED" if re.search(r"lat\s*=\s*0\s+and\s*=\s*0", out) else "PROVED"
        elif "SATISFIABLE" in sat_out:
            verdict = "DISPROVED"
            cex_frame = 0
        else:
            verdict = "UNDECIDED"
    elif "UNDECIDED" in out:
        verdict = "UNDECIDED"
    else:
        verdict = "ERROR"
    return verdict, elapsed, last_frame, cex_frame


_RIC3_NAMES = ("ric3", "aiger ric3")

# Runs on the SSH host next to the uploaded single-property models p_<index>.aig.
# `-e ic3` is rIC3's single-process engine. Its default, `portfolio`, starts one process per
# strategy, and a plain `timeout` then leaves them running; the pkill line is a safety net for the
# same reason and only matches processes started on this job's own files.
_RIC3_REMOTE_SCRIPT = """#!/bin/bash
# usage: run_ric3.sh <timeout sec> <parallel jobs>
T=$1
run_one() {
  f=$1
  s=$(date +%s%N)
  timeout -k 3 "$T" rIC3 -e ic3 "$PWD/$f" > "$f.out" 2>&1
  rc=$?
  e=$(date +%s%N)
  echo "RESULT $f $rc $(( (e - s) / 1000000 ))"
}
export -f run_one
export T
ls p_*.aig | xargs -P "$2" -I{} bash -c 'run_one {}'
pkill -9 -f "$PWD/p_" 2>/dev/null
exit 0
"""


def _ric3_verdict(returncode: int, timed_out: bool = False) -> str:
    """rIC3 follows the model-checking competition convention: exit 20 = safe, 10 = unsafe (never 0)."""
    if timed_out or returncode in (124, 137):
        return "TIMEOUT"
    return {20: "PROVED", 10: "DISPROVED"}.get(returncode, "ERROR")


def _parse_ric3_results(stdout: str) -> dict[int, tuple[str, float]]:
    """`RESULT p_<index>.aig <exit code> <milliseconds>` lines of the remote script -> {index: (verdict, sec)}."""
    out: dict[int, tuple[str, float]] = {}
    for m in re.finditer(r"^RESULT p_(\d+)\.aig (-?\d+) (\d+)\s*$", stdout, re.MULTILINE):
        out[int(m.group(1))] = (_ric3_verdict(int(m.group(2))), round(int(m.group(3)) / 1000.0, 3))
    return out


def _run_ric3_batch(
    folded_aig: Path,
    indices: Sequence[int],
    out_dir: Path,
    timeout_sec: int,
    workers: int,
    target: str,
    config: FPVConfig,
) -> dict[str, Any]:
    """
    Run rIC3 on the given properties, each on its own cone (cut and cleaned by ABC from the folded
    model, so the constraints are in it). `target` "local" needs rIC3 in the local tool chain;
    any other value uploads the cones to the SSH host. Returns {"label", "results": {index: (verdict, sec)},
    "warning"}; a property missing from `results` was not decided by rIC3.
    """
    label = "rIC3" if target == "local" else "rIC3 (remote)"
    if target == "local" and not config.has_tool("rIC3"):
        return {"label": label, "results": {}, "warning": (
            "rIC3 was requested but is not in the local tool chain (the Windows build of the OSS CAD Suite "
            "has none). It was skipped. On a Linux host, or with target='testhost', it runs."
        )}
    ric3_dir = out_dir / "ric3"
    ric3_dir.mkdir(exist_ok=True)

    def cut(idx: int) -> Optional[Path]:
        dst = ric3_dir / f"p_{idx}.aig"
        cmd = f"read_aiger {to_posix_path(folded_aig)}; cone -O {idx} -R 1; scleanup; write_aiger {to_posix_path(dst)}"
        r = run_command([config.tool_path("yosys-abc"), "-c", cmd], cwd=out_dir, timeout_sec=120, config=config)
        return dst if r.returncode == 0 and dst.exists() else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        cones = dict(zip(indices, pool.map(cut, indices)))
    ready = {idx: path for idx, path in cones.items() if path is not None}
    if not ready:
        return {"label": label, "results": {}, "warning": "rIC3: ABC could not write the single-property models."}

    if target == "local":
        def solve(idx: int) -> tuple[int, tuple[str, float]]:
            r = run_command([config.tool_path("rIC3"), "-e", "ic3", str(ready[idx])], cwd=ric3_dir,
                            timeout_sec=timeout_sec, config=config)
            return idx, (_ric3_verdict(r.returncode, r.timed_out), r.elapsed_sec)

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            return {"label": label, "results": dict(pool.map(solve, sorted(ready))), "warning": None}

    script = ric3_dir / "run_ric3.sh"
    script.write_text(_RIC3_REMOTE_SCRIPT, encoding="utf-8", newline="\n")
    jobs = max(1, min(len(ready), 16))
    budget = (-(-len(ready) // jobs)) * (timeout_sec + 5) + 60
    try:
        rr = run_remote_bundle(
            {script.name: script, **{p.name: p for p in ready.values()}},
            f"bash run_ric3.sh {int(timeout_sec)} {jobs}",
            timeout_sec=budget,
            fetch_vcds=False,
            config=config,
        )
    except Exception as exc:  # no SSH client, host unreachable, ...
        return {"label": label, "results": {}, "warning": f"rIC3 on the SSH host failed: {exc}"}
    results = _parse_ric3_results(rr.run.stdout)
    warning = None
    if not results:
        warning = "rIC3 on the SSH host returned no result: " + rr.run.combined_output.strip()[-400:]
    elif not rr.remote_cleaned:
        warning = "rIC3 ran, but the temporary directory on the SSH host could not be removed."
    return {"label": label, "results": results, "warning": warning}


def _run_pono_property(
    btor_path: Path,
    btor_idx: int,
    engine_opt: str,
    cwd: Path,
    timeout_sec: int,
    config: FPVConfig,
) -> tuple[str, float]:
    if not btor_path.exists():
        return "ERROR", 0.0
    t0 = time.monotonic()
    r = run_command(
        [config.tool_path("pono"), "-e", engine_opt, "-p", str(btor_idx), str(btor_path)],
        cwd=cwd,
        timeout_sec=timeout_sec,
        config=config,
    )
    elapsed = round(time.monotonic() - t0, 3)
    lines = [ln.strip().lower() for ln in r.combined_output.splitlines() if ln.strip()]
    if r.timed_out:
        return "TIMEOUT", elapsed
    if "unsat" in lines:
        return "PROVED", elapsed
    if "sat" in lines:
        return "DISPROVED", elapsed
    return "UNDECIDED", elapsed


def prove_per_property(
    files: Sequence[str | Path],
    top: str,
    *,
    aux_files: Optional[Sequence[str | Path]] = None,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    async2sync: bool = False,
    per_property_timeout_sec: int = 120,
    max_workers: Optional[int] = None,
    property_indices: Optional[Sequence[int]] = None,
    fallback_engines: Optional[Sequence[str]] = ("abc dprove", "pono ic3bits"),
    reuse_proved: bool = False,
    target: str = "local",
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Decompose a multi-assertion design into ONE folded AIGER (+ optional BTOR) model via a single
    Yosys elaboration, then prove each assertion independently in parallel with ABC:
      `cone -O k -R 1; scleanup; pdr`.
    For any assertion that returns UNDECIDED or TIMEOUT under `abc pdr`, automatically escalates
    that single assertion through `fallback_engines` (default: `("abc dprove", "pono ic3bits")`).

    With `reuse_proved`, the assertions that are still open after that are retried with the ones
    already proved added as invariant constraints, for up to `_MAX_CHAIN_ROUNDS` rounds while a round
    proves something new. Only unbounded proofs are reused, and only in later rounds, so nothing is
    ever assumed before it is proved.

    `property_indices` refers to zero-based outputs of this elaboration. A subset may have
    `all_selected_proved=True`, but `all_proved` additionally requires full active coverage.

    "rIC3" in `fallback_engines` changes the order: PDR on everything (it settles the easy ones at
    once), rIC3 on what is open, then the other fallback engines on what rIC3 left. `target` says
    where rIC3 runs ("local", or "testhost" for the SSH host as in run_sby; "remote" is accepted
    as the same thing); everything else always runs locally.
    """
    if target not in ("local", "testhost", "remote"):
        raise ValueError("target must be 'local' or 'testhost'")
    workdir = create_isolated_workdir("ai4fpv_pp_")
    try:
        hdl_local, _aux_local, _fmap = _stage_files_unique(files, aux_files, workdir)

        fb_list = [e.strip().lower() for e in (fallback_engines or []) if e and e.strip()]
        use_ric3 = any(e in _RIC3_NAMES for e in fb_list)
        fb_list = [e for e in fb_list if e not in _RIC3_NAMES]
        warnings: list[str] = []
        need_btor = any(e.startswith("pono") for e in fb_list)

        # Step 1: Direct single Yosys elaboration -> AIGER + .ywa (and optional BTOR + btor .ywa)
        resolved_fe, read_lines = build_read_commands(
            hdl_local,
            top=top,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            formal=True,
            use_basenames=True,
            config=config,
        )
        pre_p, post_p = build_probe_and_cutpoint_commands(
            top,
            probes=probes,
            post_mem_probes=post_mem_probes,
            cutpoints=cutpoints,
        )

        out_dir = workdir / "pp_work"
        out_dir.mkdir(parents=True, exist_ok=True)
        aig_ys = workdir / "design_aiger_pp.ys"
        aig_path = out_dir / "design_pp.aig"
        ywa_path = out_dir / "design_pp.ywa"
        props_json = out_dir / "design_pp_props.json"
        btor_path = out_dir / "design_pp.btor"
        btor_ywa_path = out_dir / "design_pp_btor.ywa"

        btor_export_lines = (
            [
                "dffunmap",
                "setundef -anyseq",
                "opt_clean",
                f"write_btor -ywmap {to_posix_path(btor_ywa_path)} {to_posix_path(btor_path)}",
            ]
            if need_btor
            else []
        )

        # Flatten BEFORE probes/cutpoints so hierarchical flattened wire names exist in `top`.
        # async2sync is required to lower edge-triggered $check cells emitted by slang/SV into AIGER.
        # `delete -output` removes regular top-level output ports before BTOR/AIGER export (matching
        # SBY's own aiger backend), ensuring PO index k corresponds 1:1 to .ywa `asserts[k]`.
        ys_lines = list(read_lines) + [
            *build_probe_keep_commands(top, probes=probes, post_mem_probes=post_mem_probes),
            f"prep -top {top}",
            "flatten",
            *pre_p,
            "async2sync",
            "chformal -lower",
            "chformal -live -fair -cover -remove",
            "delete -output",
            "opt_clean",
            "memory_map",
            *post_p,
            "opt -fast",
            *btor_export_lines,
            "techmap",
            "opt -fast",
            "dffunmap",
            "setundef -anyseq",
            "aigmap",
            "opt_clean",
            f"write_aiger -zinit -ywmap {to_posix_path(ywa_path)} {to_posix_path(aig_path)}",
            # Side table only: source location of every assertion cell, keyed by the same cell names
            # the .ywa map uses. Unlabelled assertions get frontend-generated names (`$18` under
            # slang) that say nothing about where they are. The design itself is not touched --
            # `rename -src` was tried and crashes Yosys on real slang-elaborated designs.
            "select t:$assert",
            f"write_json -selected {to_posix_path(props_json)}",
            "select -clear",
        ]
        aig_ys.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")

        r2 = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(aig_ys)],
            cwd=workdir,
            timeout_sec=240,
            config=config,
        )
        if r2.returncode != 0 or not aig_path.exists() or not ywa_path.exists():
            return {
                "ok": False,
                "stage": "yosys_aiger_export",
                "frontend": resolved_fe,
                "error": r2.combined_output[-3000:],
            }

        # Fold constraints (assumes + init) into every bad-state output using ABC `fold`.
        # Fail-closed if `fold` fails: silently falling back to the unfolded AIGER would drop assumes.
        folded_aig = out_dir / "design_pp_fold.aig"
        fold_res = run_command(
            [
                config.tool_path("yosys-abc"),
                "-c",
                f"read_aiger {to_posix_path(aig_path)}; fold; write_aiger {to_posix_path(folded_aig)}",
            ],
            cwd=out_dir,
            timeout_sec=120,
            config=config,
        )
        if fold_res.returncode != 0 or not folded_aig.exists():
            return {
                "ok": False,
                "stage": "abc_fold",
                "frontend": resolved_fe,
                "error": (
                    "ABC `fold` failed while folding assumes/constraints into AIGER bad states; "
                    "aborting (fail-closed) rather than dropping constraints.\n"
                    + fold_res.combined_output[-2000:]
                ),
            }
        target_aig = folded_aig

        # Parse .ywa JSON map to enumerate assert outputs in exact AIGER output order
        ywa = json.loads(ywa_path.read_text(encoding="utf-8"))
        assert_list = ywa.get("asserts", [])
        if not assert_list:
            message = "No active assertions remained after Yosys elaboration; no property was proved."
            return {
                "ok": False,
                "verdict": "NO_ACTIVE_ASSERTIONS",
                "all_proved": False,
                "all_selected_proved": False,
                "frontend": resolved_fe,
                "top": top,
                "total_properties": 0,
                "checked_properties": 0,
                "summary": {},
                "properties": [],
                "error": message,
                "warnings": [message],
            }

        # Build name -> btor property index map when BTOR was exported
        btor_idx_by_name: dict[str, int] = {}
        if need_btor and btor_ywa_path.exists():
            btor_ywa = json.loads(btor_ywa_path.read_text(encoding="utf-8"))
            for b_idx, b_meta in enumerate(btor_ywa.get("asserts", [])):
                btor_idx_by_name[_normalize_ywa_assert_name(b_meta)] = b_idx

        src_by_name = _load_assert_sources(props_json)

        indices = list(range(len(assert_list)))
        if property_indices is not None:
            indices = list(dict.fromkeys(property_indices))
            if not indices:
                raise ValueError("`property_indices` cannot be empty when specified.")
            invalid = [i for i in indices if not 0 <= i < len(assert_list)]
            if invalid:
                raise ValueError(f"property_indices {invalid} out of range 0..{len(assert_list) - 1}.")
            if len(indices) < len(assert_list):
                warnings.append(
                    f"Partial proof scope: checking {len(indices)}/{len(assert_list)} active assertions. "
                    "`all_selected_proved` only covers this selection; the rest are unchecked."
                )

        workers = max_workers or config.max_local_workers

        def _solve_one(
            idx: int,
            model_aig: Path = target_aig,
            chain_round: int = 0,
            engines: Optional[Sequence[str]] = None,
            skip_pdr: bool = False,
        ) -> dict[str, Any]:
            # chain_round > 0: `model_aig` carries the proved assertions as constraints. The BTOR
            # model does not, and pono already had its turn on it, so only the ABC engines run.
            # `engines`: fallback engines for this call (default: all of them). `skip_pdr`: PDR
            # already ran on this property in an earlier pass.
            fbs = fb_list if engines is None else list(engines)
            prop_name = _normalize_ywa_assert_name(assert_list[idx])
            verdict, elapsed, engine_used = "UNDECIDED", 0.0, "none"
            last_frame: Optional[int] = None
            cex_frame: Optional[int] = None
            attempts: list[dict[str, Any]] = []
            if not skip_pdr:
                verdict, elapsed, last_frame, cex_frame = _run_abc_property(
                    model_aig, idx, "pdr", out_dir, per_property_timeout_sec, config
                )
                engine_used = "abc pdr"
                attempts.append({"engine": "abc pdr", "verdict": verdict, "elapsed_sec": elapsed})

            if verdict in ("UNDECIDED", "TIMEOUT") and fbs:
                for fb in fbs:
                    if fb in ("abc dprove", "dprove"):
                        v2, e2, lf2, cf2 = _run_abc_property(
                            model_aig,
                            idx,
                            f"dprove -v -T {int(per_property_timeout_sec)}",
                            out_dir,
                            per_property_timeout_sec,
                            config,
                        )
                        attempts.append({"engine": "abc dprove", "verdict": v2, "elapsed_sec": e2})
                        elapsed = round(elapsed + e2, 3)
                        if v2 in ("PROVED", "DISPROVED", "TRIVIAL_PROVED"):
                            verdict, engine_used = v2, "abc dprove"
                            last_frame = lf2 if lf2 is not None else last_frame
                            cex_frame = cf2 if cf2 is not None else cex_frame
                            break
                    elif fb.startswith("pono") and not chain_round:
                        parts = fb.split()
                        p_eng = parts[1] if len(parts) > 1 else "ic3bits"
                        b_idx = btor_idx_by_name.get(prop_name, idx)
                        v2, e2 = _run_pono_property(
                            btor_path, b_idx, p_eng, out_dir, per_property_timeout_sec, config
                        )
                        label = f"pono {p_eng}"
                        attempts.append({"engine": label, "verdict": v2, "elapsed_sec": e2})
                        elapsed = round(elapsed + e2, 3)
                        if v2 in ("PROVED", "DISPROVED"):
                            verdict, engine_used = v2, label
                            break

            item: dict[str, Any] = {
                "index": idx,
                "property": prop_name,
                "src": src_by_name.get(prop_name),
                "verdict": verdict,
                "engine_used": engine_used,
                "elapsed_sec": elapsed,
                "last_frame": last_frame,
                "cex_frame": cex_frame,
            }
            if len(attempts) > 1 or chain_round or skip_pdr:
                item["attempts"] = attempts
            return item

        results: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            # With rIC3 in the list the first pass is PDR only; the other engines wait for it.
            futures = [pool.submit(_solve_one, idx, target_aig, 0, [] if use_ric3 else None) for idx in indices]
            for fut in concurrent.futures.as_completed(futures):
                results.append(fut.result())

        results.sort(key=lambda x: x["index"])

        def _merge_later_attempts(item: dict[str, Any], later: list[dict[str, Any]], spent: float) -> None:
            first = item.pop("attempts", None) or [
                {"engine": item["engine_used"], "verdict": item["verdict"], "elapsed_sec": item["elapsed_sec"]}
            ]
            item["attempts"] = first + later
            item["elapsed_sec"] = round(item["elapsed_sec"] + spent, 3)

        if use_ric3:
            pending = {it["index"]: it for it in results if it["verdict"] in _OPEN_VERDICTS}
            if pending:
                batch = _run_ric3_batch(
                    target_aig, sorted(pending), out_dir, per_property_timeout_sec, workers, target, config
                )
                if batch["warning"]:
                    warnings.append(batch["warning"])
                for idx, (v, sec) in batch["results"].items():
                    item = pending[idx]
                    _merge_later_attempts(item, [{"engine": batch["label"], "verdict": v, "elapsed_sec": sec}], sec)
                    if v in ("PROVED", "DISPROVED"):
                        item["verdict"], item["engine_used"] = v, batch["label"]
            left = sorted(k for k, it in pending.items() if it["verdict"] in _OPEN_VERDICTS)
            if left and fb_list:
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    for new in pool.map(lambda k: _solve_one(k, target_aig, 0, None, True), left):
                        item = pending[new["index"]]
                        _merge_later_attempts(item, new.get("attempts", []), new["elapsed_sec"])
                        if new["verdict"] not in _OPEN_VERDICTS and new["verdict"] != "ERROR":
                            item["verdict"], item["engine_used"] = new["verdict"], new["engine_used"]
                            item["last_frame"] = new["last_frame"] if new["last_frame"] is not None else item["last_frame"]
                            item["cex_frame"] = new["cex_frame"] if new["cex_frame"] is not None else item["cex_frame"]

        # Retry what is still open with what is already proved as constraints. A property enters the
        # constraint set only after its own unbounded proof, in a later round than that proof.
        reuse: dict[str, Any] = {"enabled": bool(reuse_proved), "rounds": []}
        by_index = {item["index"]: item for item in results}
        for rnd in range(1, _MAX_CHAIN_ROUNDS + 1):
            if not reuse_proved:
                break
            proved = sorted(k for k, it in by_index.items() if it["verdict"] in _PROVED_VERDICTS)
            still_open = sorted(k for k, it in by_index.items() if it["verdict"] in _OPEN_VERDICTS)
            if not proved or not still_open:
                break
            raw = out_dir / f"design_pp_reuse{rnd}.aig"
            folded = out_dir / f"design_pp_reuse{rnd}_fold.aig"
            problem = _write_chained_aiger(aig_path, raw, proved)
            if problem is None:
                fold_r = run_command(
                    [
                        config.tool_path("yosys-abc"),
                        "-c",
                        f"read_aiger {to_posix_path(raw)}; fold; write_aiger {to_posix_path(folded)}",
                    ],
                    cwd=out_dir,
                    timeout_sec=120,
                    config=config,
                )
                if fold_r.returncode != 0 or not folded.exists():
                    problem = "ABC `fold` failed on the model with the proved assertions as constraints"
            if problem is not None:
                # The results so far were obtained without any reuse and stand as they are.
                reuse["skipped"] = problem
                break
            retried: list[dict[str, Any]] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_solve_one, k, folded, rnd) for k in still_open]
                for fut in concurrent.futures.as_completed(futures):
                    retried.append(fut.result())
            newly_proved: list[int] = []
            for new in sorted(retried, key=lambda x: x["index"]):
                item = by_index[new["index"]]
                first = item.pop("attempts", None) or [
                    {"engine": item["engine_used"], "verdict": item["verdict"], "elapsed_sec": item["elapsed_sec"]}
                ]
                item["attempts"] = first + [dict(a, reuse_round=rnd) for a in new["attempts"]]
                item["elapsed_sec"] = round(item["elapsed_sec"] + new["elapsed_sec"], 3)
                if new["verdict"] in _OPEN_VERDICTS or new["verdict"] == "ERROR":
                    continue
                item["verdict"] = new["verdict"]
                item["engine_used"] = new["engine_used"]
                item["last_frame"] = new["last_frame"]
                item["cex_frame"] = new["cex_frame"]
                item["reuse_round"] = rnd
                if new["verdict"] in _PROVED_VERDICTS:
                    newly_proved.append(new["index"])
            reuse["rounds"].append(
                {"round": rnd, "assumed_indices": proved, "retried_indices": still_open, "newly_proved": newly_proved}
            )
            if not newly_proved:
                break

        counts: dict[str, int] = {}
        for item in results:
            counts[item["verdict"]] = counts.get(item["verdict"], 0) + 1

        all_selected_proved = bool(results) and all(item["verdict"] in _PROVED_VERDICTS for item in results)

        return {
            "ok": True,
            "all_proved": all_selected_proved and len(results) == len(assert_list),
            "all_selected_proved": all_selected_proved,
            "frontend": resolved_fe,
            "top": top,
            "total_properties": len(assert_list),
            "checked_properties": len(results),
            "workers": workers,
            "per_property_timeout_sec": per_property_timeout_sec,
            "summary": counts,
            "properties": results,
            "reuse_of_proved": reuse,
            "warnings": warnings,
            "generated_ys": "\n".join(ys_lines) + "\n",
        }
    finally:
        cleanup_workdir(workdir)
