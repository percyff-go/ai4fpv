"""AI4FPV MCP Server exposing deterministic RTL Formal Verification tools over stdio."""

from __future__ import annotations

import concurrent.futures
import datetime
import functools
import threading
import time
from pathlib import Path
from typing import Any, Optional

import anyio
import anyio.to_thread

from .config import DEFAULT_CONFIG, OSS_CAD_SETUP_HINT, PACKAGE_ROOT
from .models_catalog import list_models, synplify_info, vendor_library
from .mutation_engine import check_mutation_coverage, check_targeted_mutations
from .remote import check_ssh_host
from .run_registry import DEFAULT_REGISTRY, hash_input_paths
from .runner import CURRENT_CONTROL, RunControl, cleanup_all_retained, run_command
from .sby_engine import _parse_sby_output, condense_sby_log, prove_per_property, run_sby
from .sec_engine import run_sec_netlist, run_sec_rtl
from .synplify_engine import run_synplify
from .vcd_cex import inspect_cex
from .yosys_utils import analyze_design, export_yosys_netlist

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerBase
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServerBase  # type: ignore

mcp = _MCPServerBase(
    name="fpv-mcp",
    instructions=(
        "AI4FPV: Deterministic RTL Formal Verification MCP Server built on OSS CAD Suite "
        "(Yosys/Slang, SymbiYosys, ABC, Bitwuzla/Boolector/Yices/Z3/Pono). "
        "Follow the rtl-fpv-workflow skill: analyze COI first, run cover before BMC, "
        "use per-property ABC PDR before monolithic prove, inspect CEX traces via fv_inspect_cex, "
        "and gate sign-off with mutation checks and semantic bridging."
    ),
)


def _cancellable_tool(fn: Any) -> Any:
    """
    Register a long-running synchronous tool so that a client-side cancel actually stops it.

    The SDK runs a plain `def` tool on a worker thread and cannot interrupt it: when the client
    cancels or aborts the request (for example after its ~30 minute silence limit) the solvers
    would keep running until `timeout_sec`. This wrapper gives the call a RunControl, visible to
    every `run_command` through `CURRENT_CONTROL`, and kills those process trees on cancellation.
    The module-level name stays the plain synchronous function for direct (test) callers.
    """

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        control = RunControl()
        token = CURRENT_CONTROL.set(control)
        try:
            return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs), abandon_on_cancel=True)
        except anyio.get_cancelled_exc_class():
            control.cancel()
            raise
        except Exception as exc:
            return {
                "ok": False,
                "status": "ERROR",
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            CURRENT_CONTROL.reset(token)

    mcp.tool()(wrapper)
    return fn


@mcp.tool()
def fv_env_check(check_remote: bool = False, ssh_host: Optional[str] = None) -> dict[str, Any]:
    """
    Check local OSS CAD Suite tools (yosys, slang plugin, sby, abc, solvers) and versions.
    Set check_remote=True ONLY when explicitly requested to probe remote SSH testhost.
    """
    cfg = DEFAULT_CONFIG
    tools_to_check = [
        "yosys",
        "sby",
        "yosys-abc",
        "bitwuzla",
        "boolector",
        "yices",
        "z3",
        "pono",
        "rIC3",
        "avy",
        "eqy",
        "mcy",
    ]
    found: dict[str, dict[str, Any]] = {}
    for t in tools_to_check:
        tp = cfg.tool_path(t)
        exists = tp != t
        found[t] = {"available": exists, "path": tp if exists else None}

    yosys_ver = ""
    if found["yosys"]["available"]:
        r = run_command([cfg.tool_path("yosys"), "-V"], timeout_sec=15, config=cfg)
        yosys_ver = r.stdout.strip()

    sby_ver = ""
    if found["sby"]["available"]:
        r = run_command([cfg.tool_path("sby"), "--version"], timeout_sec=15, config=cfg)
        sby_ver = r.stdout.strip()

    result: dict[str, Any] = {
        "oss_cad_dir": str(cfg.oss_cad_dir) if cfg.oss_cad_dir else None,
        "slang_plugin_available": cfg.has_slang_plugin(),
        "vendor_library": vendor_library(cfg),
        "synplify": synplify_info(cfg),
        "yosys_version": yosys_ver,
        "sby_version": sby_ver,
        "max_local_workers": cfg.max_local_workers,
        "tools": found,
    }
    problems: list[str] = []
    if cfg.oss_cad_dir is None:
        problems.append(OSS_CAD_SETUP_HINT)
    else:
        missing = [t for t in ("yosys", "sby", "yosys-abc") if not found[t]["available"]]
        if missing:
            problems.append(f"Required tools missing from {cfg.oss_cad_dir}: {missing}. The suite looks incomplete.")
        if not (found["bitwuzla"]["available"] or found["boolector"]["available"]):
            problems.append("No SMT solver found (bitwuzla or boolector); fv_run_sby's default engine cannot run.")
        if not cfg.has_slang_plugin():
            problems.append(
                "The yosys-slang plugin is not in this suite: frontend='auto' falls back to Yosys' native "
                "SystemVerilog reader, which supports less of SystemVerilog-2012."
            )
    result["ready"] = cfg.oss_cad_dir is not None and all(found[t]["available"] for t in ("yosys", "sby", "yosys-abc"))
    result["problems"] = problems
    if check_remote:
        result["remote"] = check_ssh_host(ssh_host=ssh_host, config=cfg)
    return result


@mcp.tool()
def fv_list_models(category: Optional[str] = None) -> dict[str, Any]:
    """
    List the built-in formal models installed with this edition: stand-in models for vendor IP modules
    and primitive libraries for netlist SEC. An edition may have none; the result then says so.
    Optional category filter; the unfiltered result lists the categories that exist.
    """
    return list_models(category=category, config=DEFAULT_CONFIG)


@mcp.tool()
def fv_analyze_design(
    files: list[str],
    top: str,
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    timeout_sec: int = 120,
    aux_files: Optional[list[str]] = None,
    run_synplify_check: bool = False,
    synplify_top: Optional[str] = None,
    synplify_files: Optional[list[str]] = None,
) -> dict[str, Any]:
    """
    Elaborate RTL + formal harness to inspect state complexity (FF/memory leaderboard),
    inventory asserts/assumes/covers, detect missing/blackbox modules, and warn on
    Yosys-vs-Synplify-vs-Questa silent semantic-divergence hazards.
    aux_files (.mem/.hex/.dat ROM tables read by $readmemh/$readmemb) are staged into the
    working directory without being passed to the HDL frontend.
    Set run_synplify_check=True (when Synplify Pro is installed locally; check fv_env_check)
    to also run a fast Synplify Pro compile cross-check on the DUT (pass synplify_files/synplify_top
    if `files`/`top` include a formal harness wrapper) to catch real synthesis latches and warnings.
    """
    res = analyze_design(
        files=files,
        top=top,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        aux_files=aux_files,
        timeout_sec=timeout_sec,
        config=DEFAULT_CONFIG,
    )
    if run_synplify_check:
        syn = run_synplify(
            files=synplify_files or files,
            top=synplify_top or top,
            mode="compile",
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            aux_files=aux_files,
            timeout_sec=max(timeout_sec, 120),
            config=DEFAULT_CONFIG,
        )
        res["synplify"] = {
            k: syn[k]
            for k in (
                "ok",
                "top",
                "device",
                "elapsed_sec",
                "error_count",
                "warning_count",
                "errors",
                "warnings",
                "inferred_latch_count",
                "inferred_latches",
                "inferred_rams",
                "inferred_clocks",
                "error",
            )
            if k in syn
        }
        if syn.get("inferred_latch_count", 0) > 0:
            res.setdefault("semantic_hazards", []).append(
                {
                    "rule": "synplify_inferred_latch",
                    "severity": "high",
                    "file": syn["inferred_latches"][0].get("file", ""),
                    "line": syn["inferred_latches"][0].get("line", 0),
                    "snippet": syn["inferred_latches"][0].get("code", ""),
                    "message": (
                        f"Synplify Pro compile inferred {syn['inferred_latch_count']} latch(es): "
                        + syn["inferred_latches"][0].get("message", "")
                    ),
                }
            )
    return res


@_cancellable_tool
def fv_run_synplify(
    files: list[str],
    top: str,
    mode: str = "compile",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[list[str]] = None,
    technology: Optional[str] = None,
    part: Optional[str] = None,
    package: Optional[str] = None,
    speed_grade: Optional[str] = None,
    disable_io_insertion: bool = True,
    output_vm_path: Optional[str] = None,
    keep_vm: bool = True,
    timeout_sec: int = 300,
) -> dict[str, Any]:
    """
    Run Synplify Pro in an isolated workspace for RTL synthesis cross-checking or `.vm` netlist generation.
      - mode='compile' (default, fast): RTL compile + premap diagnostics (inferred latches, RAMs,
        inferred clocks, real synthesis warnings/errors) without full place-and-route mapping.
      - mode='synthesize': full synthesis producing a `.vm` gate-level netlist (`vm_path`, directly
        usable by `fv_run_sec_netlist`) and primitive resource usage counts.
    Requires Synplify Pro installed locally (auto-discovered via models/catalog.json or FPV_SYNPLIFY_BIN;
    check `fv_env_check()['synplify']`). Pass DUT RTL files only (not the formal harness).
    """
    in_files = [*files, *(aux_files or [])]
    pre_entries = hash_input_paths(in_files)
    res = run_synplify(
        files=files,
        top=top,
        mode=mode,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        aux_files=aux_files,
        technology=technology,
        part=part,
        package=package,
        speed_grade=speed_grade,
        disable_io_insertion=disable_io_insertion,
        output_vm_path=output_vm_path,
        keep_vm=keep_vm,
        timeout_sec=timeout_sec,
        control=CURRENT_CONTROL.get(),
        config=DEFAULT_CONFIG,
    )
    res.update(
        DEFAULT_REGISTRY.record(
            "fv_run_synplify",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            config=DEFAULT_CONFIG,
        )
    )
    return res


@_cancellable_tool
def fv_run_sby(
    sby_file: Optional[str] = None,
    task: Optional[str] = None,
    files: Optional[list[str]] = None,
    top: Optional[str] = None,
    mode: str = "bmc",
    depth: int = 20,
    engine: str = "smtbmc bitwuzla",
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[list[str]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[list[str]] = None,
    async2sync: bool = False,
    multiclock: bool = False,
    expect: Optional[str] = None,
    required_min_depth: Optional[int] = None,
    timeout_sec: int = 300,
    target: str = "local",
    ssh_host: Optional[str] = None,
    keep_traces: bool = True,
    skip: Optional[int] = None,
    extra_options: Optional[list[str]] = None,
    strict_probes: bool = True,
    log_lines: int = 30,
    background: bool = False,
) -> dict[str, Any]:
    """
    Run a SymbiYosys (SBY) job in an isolated workspace with reliable process-tree timeout.
    Supports either an existing .sby file OR declarative files+top+aux_files+probes+cutpoints.
    aux_files (.mem/.hex/.dat ROM tables) are staged into [files] without being passed to read_slang.
    target='local' runs with the local OSS CAD Suite; target='testhost' offloads over SSH and cleans remote temp dirs.

    Long runs: MCP clients abort a call that stays silent for about 30 minutes. For anything that
    may exceed ~20 minutes pass background=True (supported for both target='local' and
    target='testhost'): the call returns a `job_id` immediately; poll it with fv_job_status
    (which reports the BMC step reached so far) and stop it with fv_job_cancel.
    The server executes simultaneous calls in parallel, but a client may send the calls of one
    message one at a time; background jobs (up to max_local_workers) overlap regardless.
    Cancelling a blocking call from the client kills its solver processes.

    Reading the result: `status` is what the engines found. A task declared with `expect fail`
    (a reachability check) ends with status="FAIL" when it SUCCEEDS; `expectation_met` and
    `status_note` say whether the outcome is the one the task asked for. TIMEOUT / UNKNOWN /
    CANCELLED are not passes. `cex_step` reports the failing BMC step / ABC frame whenever a
    counterexample is found.

    skip=N (bmc/cover) skips assertion checks for the first N steps; extra_options adds raw lines
    to the generated [options] section. For single-clock declarative smtbmc runs with
    keep_traces=True, SBY writes `.yw` (`vcd off`) and `yosys sim` replays `.vcd` quickly;
    keep_traces=False skips VCDs completely. log_tail is condensed to log_lines lines; any
    non-PASS run with keep_traces=True saves the full log to `log_file`.
    Probe wires named in probes/post_mem_probes are kept automatically (no `(* keep *)` needed);
    unbound top-level harness wires fail the run by default (strict_probes=True) and are reported
    separately from internal DUT undriven wires. Declare intentional free inputs as `input` ports
    or `$anyseq`, or pass strict_probes=False.
    """
    kwargs: dict[str, Any] = dict(
        sby_file=sby_file,
        task=task,
        files=files,
        top=top,
        mode=mode,
        depth=depth,
        engine=engine,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        aux_files=aux_files,
        probes=probes,
        post_mem_probes=post_mem_probes,
        cutpoints=cutpoints,
        async2sync=async2sync,
        multiclock=multiclock,
        expect=expect,
        required_min_depth=required_min_depth,
        timeout_sec=timeout_sec,
        target=target,
        ssh_host=ssh_host,
        keep_traces=keep_traces,
        skip=skip,
        extra_options=extra_options,
        strict_probes=strict_probes,
        log_lines=log_lines,
        config=DEFAULT_CONFIG,
    )
    in_files = [*(files or []), *(aux_files or [])]
    if sby_file:
        in_files.append(sby_file)

    run_meta = {
        "top": top,
        "params": dict(params) if params else {},
        "defines": list(defines) if defines else [],
        "task": task,
    }

    def _run(control: Optional[RunControl] = None) -> dict[str, Any]:
        pre_entries = hash_input_paths(in_files)
        res = run_sby(**kwargs, control=control)
        rec_info = DEFAULT_REGISTRY.record(
            "fv_run_sby",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            metadata=run_meta,
            config=DEFAULT_CONFIG,
        )
        res.update(rec_info)
        # Warn if a BMC PASS had no prior cover PASS on these inputs in this session,
        # or if a same-config cover PASS had max_cover_step >= BMC depth.
        if (
            res.get("mode") == "bmc"
            and res.get("status") == "PASS"
            and res.get("expected_status") == "pass"
            and rec_info.get("input_digest")
        ):
            cov = DEFAULT_REGISTRY.prior_cover_summary(
                rec_info["input_digest"],
                top=top,
                params=params,
                defines=defines,
            )
            cov_warn: Optional[str] = None
            if not cov["any_cover_pass"]:
                cov_warn = (
                    "No prior `mode='cover'` PASS was recorded for these input files in this session; "
                    "BMC PASS can be vacuous if assumptions over-constrain the harness. "
                    "Run `mode='cover'` to confirm scenarios are reachable."
                )
            elif (
                required_min_depth is None
                and cov["same_config_max_cover_step"] is not None
                and res.get("depth") is not None
                and int(res["depth"]) <= int(cov["same_config_max_cover_step"])
            ):
                mcs = int(cov["same_config_max_cover_step"])
                cov_warn = (
                    f"BMC depth ({res['depth']}, max checked step {int(res['depth']) - 1}) does not exceed "
                    f"the max_cover_step ({mcs}) recorded for this configuration in this session; "
                    f"assertions may pass vacuously before cover fires. Use depth >= {mcs + 1}."
                )
            if cov_warn:
                res.setdefault("warnings", []).append(cov_warn)
                DEFAULT_REGISTRY.append_warning(rec_info["run_id"], cov_warn)
        return _compact_repeated_sby(res)

    if background:
        if sby_file and target == "testhost":
            raise ValueError(
                "For remote 'testhost' execution, pass structured files+top so the minimal bundle can be shipped cleanly."
            )
        tgt_tag = f" target={target}" if target != "local" else ""
        return _start_job("fv_run_sby", _run, summary=f"{mode} depth={depth} top={top or sby_file}{tgt_tag}")

    res = _run(CURRENT_CONTROL.get())
    if timeout_sec > _CLIENT_SILENCE_LIMIT_SEC - 300:
        res.setdefault("warnings", []).append(
            f"timeout_sec={timeout_sec} is close to or above the ~{_CLIENT_SILENCE_LIMIT_SEC}s limit after which MCP "
            "clients abort a silent call. Use background=True with fv_job_status for runs this long."
        )
    return res


# ---------------------------------------------------------------------------------------------
# Background jobs: start / poll / cancel long SBY runs without holding one MCP call open.
# ---------------------------------------------------------------------------------------------
_CLIENT_SILENCE_LIMIT_SEC = 1800
_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict[str, Any]] = {}
_SEEN_SBY_SHAS: set[str] = set()
_JOB_SEQ = 0
_JOB_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=max(1, int(DEFAULT_CONFIG.max_local_workers)), thread_name_prefix="fpv_job"
)
_MAX_FINISHED_JOBS = 32


def _compact_repeated_sby(res: dict[str, Any]) -> dict[str, Any]:
    """Avoid repeating the same 2+ KB generated .sby script across consecutive calls."""
    sha = res.get("generated_sby_sha")
    if not sha or "generated_sby" not in res:
        return res
    with _JOBS_LOCK:
        already_seen = sha in _SEEN_SBY_SHAS
        _SEEN_SBY_SHAS.add(sha)
    if already_seen:
        res["generated_sby"] = f"(unchanged; sha={sha}, identical to an earlier run in this session)"
    return res


def _start_job(tool: str, fn: Any, *, summary: str) -> dict[str, Any]:
    global _JOB_SEQ
    control = RunControl()
    with _JOBS_LOCK:
        _JOB_SEQ += 1
        job_id = f"job_{_JOB_SEQ:04d}"
        finished = [j for j, rec in _JOBS.items() if rec["future"].done()]
        for old in finished[: max(0, len(finished) - _MAX_FINISHED_JOBS)]:
            _JOBS.pop(old, None)
        _JOBS[job_id] = {
            "tool": tool,
            "summary": summary,
            "control": control,
            "started": time.monotonic(),
            "future": _JOB_POOL.submit(fn, control),
        }
        queued = sum(1 for rec in _JOBS.values() if not rec["future"].done())
    return {
        "job_id": job_id,
        "state": "RUNNING",
        "summary": summary,
        "active_jobs": queued,
        "max_parallel_jobs": DEFAULT_CONFIG.max_local_workers,
        "next": "Poll with fv_job_status(job_id, wait_sec=...) or stop with fv_job_cancel(job_id).",
    }


def _job_progress(control: RunControl) -> dict[str, Any]:
    """Read SBY's own live logfile (local) or streamed SSH stdout (remote) for progress."""
    text = ""
    wd = control.workdir
    if wd is not None and wd.exists():
        logs = sorted(wd.rglob("logfile.txt"), key=lambda p: p.stat().st_mtime if p.exists() else 0)
        if logs:
            try:
                text = logs[-1].read_text(encoding="utf-8", errors="replace")
            except OSError:
                return {"progress": "log temporarily unreadable"}
    if not text:
        text = control.live_output()
    if not text:
        if control.remote_host:
            return {"progress": f"running on remote host '{control.remote_host}' (staging/elaborating)"}
        if wd is None or not wd.exists():
            return {"progress": "not started yet (queued or staging files)"}
        return {"progress": "elaborating (no SBY log yet)"}
    parsed = _parse_sby_output(text)
    out: dict[str, Any] = {
        "max_bmc_step": parsed["max_bmc_step"],
        "max_pdr_frame": parsed["max_pdr_frame"],
        "max_induct_step": parsed["max_induct_step"],
        "covers_reached": len(parsed["covers_reached"]),
        "failed_assertions": parsed["failed_assertions"],
        "log_tail": condense_sby_log(text, 6),
    }
    if parsed["in_progress_bmc_step"] is not None:
        out["in_progress_bmc_step"] = parsed["in_progress_bmc_step"]
    return out


@mcp.tool()
def fv_job_status(
    job_id: Optional[str] = None,
    wait_sec: int = 0,
    include_sby: bool = False,
) -> dict[str, Any]:
    """
    Poll a background job started with fv_run_sby(background=True).
    While running it returns state='RUNNING' with the deepest BMC step / PDR frame reached so far;
    once finished it returns state='DONE' plus the complete fv_run_sby result under `result`
    (`generated_sby` is omitted by default to save tokens; pass include_sby=True to include it).
    wait_sec (max 900) blocks up to that long for completion, so one call can replace many polls.
    Omit job_id to list all jobs of this server session.
    """
    if job_id is None:
        with _JOBS_LOCK:
            items = list(_JOBS.items())
        return {
            "jobs": [
                {
                    "job_id": j,
                    "tool": rec["tool"],
                    "summary": rec["summary"],
                    "state": "DONE" if rec["future"].done() else "RUNNING",
                    "elapsed_sec": round(time.monotonic() - rec["started"], 1),
                }
                for j, rec in items
            ]
        }
    with _JOBS_LOCK:
        rec = _JOBS.get(job_id)
    if rec is None:
        return {"ok": False, "error": f"Unknown job_id '{job_id}' (jobs do not survive an MCP server restart)."}
    fut: concurrent.futures.Future[dict[str, Any]] = rec["future"]
    if not fut.done() and wait_sec > 0:
        try:
            fut.result(timeout=min(int(wait_sec), 900))
        except concurrent.futures.TimeoutError:
            pass
        except Exception:
            pass
    if not fut.done():
        return {
            "job_id": job_id,
            "state": "RUNNING",
            "summary": rec["summary"],
            "elapsed_sec": round(time.monotonic() - rec["started"], 1),
            **_job_progress(rec["control"]),
        }
    exc = fut.exception()
    if exc is not None:
        return {"job_id": job_id, "state": "DONE", "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    res = dict(fut.result())
    if not include_sby and "generated_sby" in res:
        res.pop("generated_sby", None)
    return {"job_id": job_id, "state": "DONE", "summary": rec["summary"], "result": res}


@mcp.tool()
def fv_job_cancel(job_id: str) -> dict[str, Any]:
    """
    Cancel a background job: kills its whole process tree (sby, yosys-smtbmc, solvers).
    The job then finishes with status='CANCELLED'; fv_job_status still returns the step it reached.
    """
    with _JOBS_LOCK:
        rec = _JOBS.get(job_id)
    if rec is None:
        return {"ok": False, "error": f"Unknown job_id '{job_id}'."}
    if rec["future"].done():
        return {"ok": True, "job_id": job_id, "state": "DONE", "note": "Job had already finished."}
    progress = _job_progress(rec["control"])
    rec["control"].cancel()
    final_res: Optional[dict[str, Any]] = None
    try:
        final_res = rec["future"].result(timeout=30)
    except Exception:
        pass
    prog_out = {k: v for k, v in progress.items() if k != "log_tail"}
    if isinstance(final_res, dict):
        # After process termination stdout buffers flush, so final_res may have deeper progress
        # (especially for abc bmc3) than the pre-cancel logfile snapshot.
        for key in ("max_bmc_step", "in_progress_bmc_step", "max_pdr_frame", "max_induct_step"):
            if final_res.get(key) is not None:
                prog_out[key] = final_res[key]
    return {
        "ok": True,
        "job_id": job_id,
        "state": "DONE" if rec["future"].done() else "CANCELLING",
        "progress_at_cancel": prog_out,
    }


@mcp.tool()
def fv_prove_per_property(
    files: list[str],
    top: str,
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[list[str]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[list[str]] = None,
    async2sync: bool = False,
    per_property_timeout_sec: int = 120,
    max_workers: Optional[int] = None,
    property_indices: Optional[list[int]] = None,
    fallback_engines: Optional[list[str]] = None,
    reuse_proved: bool = False,
    target: str = "local",
) -> dict[str, Any]:
    """
    Elaborate ONCE into a folded AIGER (+ optional BTOR) model, then prove every assertion independently
    in parallel using ABC (`cone -O k -R 1; scleanup; pdr`).
    For any assertion that returns UNDECIDED or TIMEOUT, automatically retries that single assertion via
    `fallback_engines` (default when omitted: `["abc dprove", "pono ic3bits"]`; pass `[]` to disable).
    rIC3 is one more engine where it is installed: Linux builds of the OSS CAD Suite have it, the
    Windows build does not. Installed locally, it is in the default list; it runs right after PDR,
    before the other fallback engines, on each open assertion's own cone. `target="testhost"` runs rIC3 (only rIC3) on
    the SSH host instead; use it only when the user asked for the remote host. If rIC3 cannot run,
    `warnings` says so and the other engines proceed as usual.
    With `reuse_proved=True`, assertions still open after that are retried with the assertions
    already proved in this call added as constraints (up to 3 rounds). Use it when the harness has
    helper invariants (`h_*`): a property can then rest on helpers that were proved on their own.
    It does not help a group of invariants that only hold together (use fv_run_sby mode="prove"
    for those), and on a harness without helpers it has not proved anything new so far, while
    each round can cost one more per-property timeout for every open assertion; hence off by
    default. A result obtained this way has `reuse_round`, and `reuse_of_proved.rounds` lists
    what was assumed in each round.
    Each result has `property` (the label, or a generated name such as `$18` for an unlabelled
    assertion) and `src` (`file:line`). `src` is null only when the frontend recorded no location:
    slang does this for assertions produced by a macro; use frontend="yosys_sv" to locate those.
    """
    if fallback_engines is None:
        # Where rIC3 is installed next to the other tools it is part of the default list.
        fb: Any = ("rIC3", "abc dprove", "pono ic3bits") if DEFAULT_CONFIG.has_tool("rIC3") else ("abc dprove", "pono ic3bits")
    else:
        fb = fallback_engines
    in_files = [*files, *(aux_files or [])]
    pre_entries = hash_input_paths(in_files)
    res = prove_per_property(
        files=files,
        top=top,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        aux_files=aux_files,
        probes=probes,
        post_mem_probes=post_mem_probes,
        cutpoints=cutpoints,
        async2sync=async2sync,
        per_property_timeout_sec=per_property_timeout_sec,
        max_workers=max_workers,
        property_indices=property_indices,
        fallback_engines=fb,
        reuse_proved=reuse_proved,
        target=target,
        config=DEFAULT_CONFIG,
    )
    res.update(
        DEFAULT_REGISTRY.record(
            "fv_prove_per_property",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            config=DEFAULT_CONFIG,
        )
    )
    return res


@mcp.tool()
def fv_verify_certificate(
    files: list[str],
    top: str,
    property: str,
    certificate_file: str,
    invariant: str,
    step_lemmas: Optional[list[str]] = None,
    warmup: int = 2,
    solver: str = "z3",
    signals: Optional[list[str]] = None,
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[list[str]] = None,
    probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[list[str]] = None,
    timeout_sec: int = 600,
    model_out: Optional[str] = None,
) -> dict[str, Any]:
    """
    Check an inductive invariant you propose for ONE assertion that the automatic engines could not
    prove. Nothing in the certificate is trusted: the property is `PROVED` only if an SMT solver
    refutes the negation of every obligation (reset window, invariant initiation, property in the
    next frame, each step lemma, invariant consecution).

    `property`: the assertion as fv_prove_per_property names it, its label, or `file:line`.
    `certificate_file`: SMT-LIB text containing only `define-fun` commands (anything else is refused)
    over the Yosys SMT model of the harness: state sort `|<top>_s|`, a signal is `(|<top>_n <path>| s)`
    (1-bit signals are Bool, wider ones BitVec), a memory word is `(select (|<top>_m <path>| s) addr)`.
    Pass `model_out` once to get the model file and read the exact names from it.
    `invariant`: name of a `(define-fun inv ((s |<top>_s|)) Bool ...)`. `step_lemmas`: names of
    `(define-fun lem ((x |<top>_s|) (y |<top>_s|) (z |<top>_s|)) Bool ...)` over three consecutive
    states, proved in the given order (each may use the ones before it) and then used for consecution.
    `warmup`: transitions after reset before the invariant must hold; earlier steps are checked directly.
    `solver`: "z3" (integers, arrays, quantifiers) or "bitwuzla" (bit-vectors and arrays only).

    status: `PROVED`; `DISPROVED` (the property fails within the reset window: a real violation, see
    `cex_step`); `NOT_PROVED` (`failed_obligation` has a counter-model: `state_values` gives the
    registers that differ between the states, your one-state functions and the `signals` you named);
    `UNKNOWN` (solver timeout or `unknown`); `ERROR` (solver error: nothing was established).
    A `PROVED` here rests on your invariant being checked, not on a search: follow it with the
    mutation check in the skill's signoff reference.
    """
    from .certificate_engine import verify_certificate

    in_files = [*files, *(aux_files or []), certificate_file]
    pre_entries = hash_input_paths(in_files)
    res = verify_certificate(
        files=files,
        top=top,
        property_name=property,
        certificate_file=certificate_file,
        invariant=invariant,
        step_lemmas=step_lemmas,
        warmup=warmup,
        solver=solver,
        signals=signals,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        aux_files=aux_files,
        probes=probes,
        cutpoints=cutpoints,
        timeout_sec=timeout_sec,
        model_out=model_out,
        config=DEFAULT_CONFIG,
    )
    res.update(
        DEFAULT_REGISTRY.record(
            "fv_verify_certificate",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            config=DEFAULT_CONFIG,
        )
    )
    return res


@mcp.tool()
def fv_inspect_cex(
    vcd_path: str,
    signals: Optional[list[str]] = None,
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
    Parse an SBY counterexample VCD (trace.vcd or trace_induct.vcd) into a compact Markdown table
    with step-0 and final-step state summaries and induction-vs-BMC triage guidance.

    One row per clock cycle (SBY's half-cycle clock-low rows are dropped). Columns follow the order
    of `signals`; every pattern you list is shown (max_signals only caps the default selection) and
    patterns that match nothing are reported in `unmatched_patterns`. A pattern is tried as an exact
    name / hierarchical suffix first and only then as a regex. Solver-internal `_witness_` signals
    are hidden unless include_witness=True. changes_only=True omits rows identical to the previous
    one. Use start_step/end_step to zoom into a window when `omitted_steps` is reported, and
    aliases={"pattern": "short_name"} to rename columns.

    only_changing_signals=True drops every signal that keeps one value for the whole trace, listed
    patterns included. On an induction trace those are returned in `step_0_constant_signals`
    (a register parked at an unreachable value never changes, and is what you are looking for).
    """
    return inspect_cex(
        vcd_path=vcd_path,
        signals=signals,
        max_signals=max_signals,
        max_steps=max_steps,
        only_changing_signals=only_changing_signals,
        start_step=start_step,
        end_step=end_step,
        changes_only=changes_only,
        include_witness=include_witness,
        aliases=aliases,
    )


@_cancellable_tool
def fv_run_sec_rtl(
    gold_files: list[str],
    gate_files: list[str],
    top_module: str,
    method: str = "auto",
    frontend: str = "auto",
    params: Optional[dict[str, Any]] = None,
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    ignore_ports: Optional[list[str]] = None,
    miter_file: Optional[str] = None,
    miter_top: Optional[str] = None,
    gold_module_name: Optional[str] = None,
    gate_module_name: Optional[str] = None,
    clock_signals: Optional[list[str]] = None,
    reset_signal: Optional[str] = None,
    reset_signals: Optional[list[str]] = None,
    reset_active_low: Optional[bool] = None,
    reset_cycles: int = 1,
    warmup_cycles: int = 0,
    valid_qualified_outputs: Optional[dict[str, list[str]]] = None,
    keep_traces: bool = True,
    seq_depth: int = 4,
    induct_steps: int = 10,
    timeout_sec: int = 300,
) -> dict[str, Any]:
    """
    Run RTL-vs-RTL Sequential Equivalence Checking (SEC).
    method='auto' (default) directly runs a reset/warmup-aware miter + ABC `dprove` proof
    (supporting multi-clock, multi-reset, and valid-qualified outputs without relying on signal names);
    pass method='equiv' explicitly to opt in to Yosys structural `equiv_induct`, or
    use 'miter_dprove' with a custom miter for latency-shifted edits.
    When keep_traces=True and NOT_EQUIVALENT, automatically dumps a readable CEX VCD for fv_inspect_cex.
    """
    in_files = [*gold_files, *gate_files]
    if miter_file:
        in_files.append(miter_file)
    pre_entries = hash_input_paths(in_files)
    res = run_sec_rtl(
        gold_files=gold_files,
        gate_files=gate_files,
        top_module=top_module,
        method=method,
        frontend=frontend,
        params=params,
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
        keep_traces=keep_traces,
        seq_depth=seq_depth,
        induct_steps=induct_steps,
        timeout_sec=timeout_sec,
        config=DEFAULT_CONFIG,
    )
    res.update(
        DEFAULT_REGISTRY.record(
            "fv_run_sec_rtl",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            config=DEFAULT_CONFIG,
        )
    )
    return res


@_cancellable_tool
def fv_run_sec_netlist(
    rtl_files: list[str],
    synplify_vm_file: Optional[str] = None,
    top_module: str = "",
    extra_prim_files: Optional[list[str]] = None,
    shared_stub_files: Optional[list[str]] = None,
    use_builtin_prims: bool = True,
    method: str = "auto",
    miter_file: Optional[str] = None,
    miter_top: Optional[str] = None,
    gold_module_name: Optional[str] = None,
    gate_module_name: Optional[str] = None,
    frontend: str = "auto",
    params: Optional[dict[str, Any]] = None,
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    ignore_ports: Optional[list[str]] = None,
    clock_signals: Optional[list[str]] = None,
    reset_signal: Optional[str] = None,
    reset_signals: Optional[list[str]] = None,
    reset_active_low: Optional[bool] = None,
    reset_cycles: int = 1,
    warmup_cycles: int = 0,
    valid_qualified_outputs: Optional[dict[str, list[str]]] = None,
    keep_traces: bool = True,
    seq_depth: int = 4,
    induct_steps: int = 10,
    technology: Optional[str] = None,
    part: Optional[str] = None,
    package: Optional[str] = None,
    speed_grade: Optional[str] = None,
    timeout_sec: int = 300,
) -> dict[str, Any]:
    """
    Run RTL-vs-Synplify (.vm) netlist SEC.
    Omit `synplify_vm_file` (when Synplify Pro is installed locally; check `fv_env_check()['synplify']`)
    to automatically synthesize `rtl_files` into a temporary `.vm` netlist and prove equivalence in one step.
    Automatically audits netlist primitives against the built-in primitive models (when this edition
    has them, see fv_list_models) plus `extra_prim_files`, converts Synplify INIT*/INJECT
    string attributes (prep_vm), parses the .vm gate netlist via Yosys native Verilog (never read_slang),
    and proves sequential equivalence. Pass `extra_prim_files` for gate-only primitive models or
    `shared_stub_files` to inject a shared hard-macro/IP boundary stub into BOTH gold and gate.
    """
    in_files = [*rtl_files, *(extra_prim_files or []), *(shared_stub_files or [])]
    if synplify_vm_file:
        in_files.append(synplify_vm_file)
    if miter_file:
        in_files.append(miter_file)
    pre_entries = hash_input_paths(in_files)
    res = run_sec_netlist(
        rtl_files=rtl_files,
        synplify_vm_file=synplify_vm_file,
        top_module=top_module,
        extra_prim_files=extra_prim_files,
        shared_stub_files=shared_stub_files,
        use_builtin_prims=use_builtin_prims,
        method=method,
        miter_file=miter_file,
        miter_top=miter_top,
        gold_module_name=gold_module_name,
        gate_module_name=gate_module_name,
        frontend=frontend,
        params=params,
        defines=defines,
        include_dirs=include_dirs,
        ignore_ports=ignore_ports,
        clock_signals=clock_signals,
        reset_signal=reset_signal,
        reset_signals=reset_signals,
        reset_active_low=reset_active_low,
        reset_cycles=reset_cycles,
        warmup_cycles=warmup_cycles,
        valid_qualified_outputs=valid_qualified_outputs,
        keep_traces=keep_traces,
        seq_depth=seq_depth,
        induct_steps=induct_steps,
        technology=technology,
        part=part,
        package=package,
        speed_grade=speed_grade,
        timeout_sec=timeout_sec,
        config=DEFAULT_CONFIG,
    )
    res.update(
        DEFAULT_REGISTRY.record(
            "fv_run_sec_netlist",
            result=res,
            input_files=in_files,
            pre_input_files=pre_entries,
            config=DEFAULT_CONFIG,
        )
    )
    return res


@mcp.tool()
def fv_check_mutation(
    files: list[str],
    top: str,
    strategy: str = "targeted",
    mutations: Optional[list[dict[str, Any]]] = None,
    target_module: Optional[str] = None,
    num_mutations: int = 20,
    seed: int = 1,
    mutation_ids: Optional[list[int]] = None,
    details_out: Optional[str] = None,
    mode: str = "bmc",
    depth: int = 20,
    engine: Optional[str] = None,
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[list[str]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[list[str]] = None,
    async2sync: bool = False,
    multiclock: bool = False,
    timeout_sec: int = 120,
) -> dict[str, Any]:
    """
    Mutation quality gate to expose vacuous or overly weak formal properties.
      - strategy='targeted': inject explicit mutations (`mutations` list) and assert every one FAILs.
        Runs via SBY with `engine` (default 'smtbmc bitwuzla'), `mode`, `async2sync`, and `multiclock`.
      - strategy='random': sample `num_mutations` Yosys mutations on `target_module` and report detection rate
        plus ALL escaped/undecided mutants untruncated (`escaped_details` / `undecided_details`).
        Pass `mutation_ids=[...]` (1-based) with the same `num_mutations` and `seed` to re-run specific mutants
        (e.g. at a deeper `depth`). Pass `details_out` to also write the full per-mutant JSON to a file.
        Always runs single-clock AIGER BMC via `abc bmc3` (the result reports `"engine": "abc bmc3"`;
        explicit other `engine`/`mode` values emit a warning, and `multiclock=True` is rejected).
    """
    in_files = [*files, *(aux_files or [])]
    pre_entries = hash_input_paths(in_files)
    if strategy == "targeted":
        if not mutations:
            raise ValueError("strategy='targeted' requires a non-empty `mutations` list.")
        if mutation_ids is not None:
            raise ValueError("`mutation_ids` only applies to strategy='random'.")
        eff_engine = engine or "smtbmc bitwuzla"
        res = check_targeted_mutations(
            files=files,
            top=top,
            mutations=mutations,
            mode=mode,
            depth=depth,
            engine=eff_engine,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            aux_files=aux_files,
            probes=probes,
            post_mem_probes=post_mem_probes,
            cutpoints=cutpoints,
            async2sync=async2sync,
            multiclock=multiclock,
            timeout_sec=timeout_sec,
            config=DEFAULT_CONFIG,
        )
        res.setdefault("engine", eff_engine)
        res.update(
            DEFAULT_REGISTRY.record(
                "fv_check_mutation",
                result=res,
                input_files=in_files,
                pre_input_files=pre_entries,
                config=DEFAULT_CONFIG,
            )
        )
        return res
    if strategy == "random":
        if not target_module:
            raise ValueError("strategy='random' requires `target_module`.")
        if multiclock:
            raise ValueError(
                "strategy='random' runs single-clock AIGER BMC (`abc bmc3`) and does not support multiclock=True; "
                "use strategy='targeted' for multiclock models."
            )
        res = check_mutation_coverage(
            files=files,
            top=top,
            target_module=target_module,
            num_mutations=num_mutations,
            seed=seed,
            bmc_depth=depth,
            mutation_ids=mutation_ids,
            details_out=details_out,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            aux_files=aux_files,
            probes=probes,
            post_mem_probes=post_mem_probes,
            cutpoints=cutpoints,
            per_mutant_timeout_sec=min(timeout_sec, 60),
            config=DEFAULT_CONFIG,
        )
        if engine is not None and engine.strip().lower() != "abc bmc3":
            res.setdefault("warnings", []).append(
                f"strategy='random' always uses 'abc bmc3' on an AIGER model; requested engine='{engine}' was ignored."
            )
        if mode != "bmc":
            res.setdefault("warnings", []).append(
                f"strategy='random' only supports mode='bmc'; requested mode='{mode}' was ignored."
            )
        res.update(
            DEFAULT_REGISTRY.record(
                "fv_check_mutation",
                result=res,
                input_files=in_files,
                pre_input_files=pre_entries,
                config=DEFAULT_CONFIG,
            )
        )
        return res
    raise ValueError(f"Unsupported strategy: {strategy}. Use 'targeted' or 'random'.")


@mcp.tool()
def fv_export_yosys_netlist(
    files: list[str],
    top: str,
    output_path: str,
    frontend: str = "auto",
    defines: Optional[list[str]] = None,
    include_dirs: Optional[list[str]] = None,
    params: Optional[dict[str, Any]] = None,
    splitnets: bool = False,
    formal: bool = False,
    timeout_sec: int = 180,
) -> dict[str, Any]:
    """
    Export Yosys-interpreted Verilog netlist for QuestaSim semantic-bridging simulation.
    Set splitnets=True when exporting for EBMC to work around bit-wise vector assignment bugs.
    """
    return export_yosys_netlist(
        files=files,
        top=top,
        output_path=output_path,
        frontend=frontend,
        defines=defines,
        include_dirs=include_dirs,
        params=params,
        splitnets=splitnets,
        formal=formal,
        timeout_sec=timeout_sec,
        config=DEFAULT_CONFIG,
    )


@mcp.tool()
def fv_generate_report(
    module_name: str,
    frontend: str,
    proof_type: str,
    bridging_status: str,
    parameters_used: dict[str, Any],
    production_extrapolation: str,
    assumptions: list[str],
    results_table: Optional[list[dict[str, Any]]] = None,
    run_ids: Optional[list[str]] = None,
    prior_manifests: Optional[list[str]] = None,
    property_sources: Optional[dict[str, str]] = None,
    cover_max_step: Optional[int] = None,
    mutation_summary: Optional[str] = None,
    cutpoints: Optional[list[str]] = None,
    formal_models: Optional[list[str]] = None,
    evidence_dir: Optional[str] = None,
    cleanup_temp_traces: bool = False,
) -> dict[str, Any]:
    """
    Generate a standardized Formal Verification Sign-off Markdown report.
    Pass `run_ids` (returned by fv_run_sby / fv_prove_per_property / fv_run_sec_* / fv_check_mutation)
    so the results table, input file SHA-256 hashes, cover depth, and mutation summary are filled in
    by the server from its own records of those runs instead of being typed by the caller.
    To carry runs across server restarts, either set `FPV_REGISTRY_PATH` (append-only JSONL registry)
    or pass previously exported `evidence_manifest.json` files via `prior_manifests`.
    If an input file changed between listed runs (`input_drift`) or WHILE a single run was executing
    (`invalid_runs`), the report and `warnings` flag it explicitly.
    Pass `property_sources` (e.g. `{"a_no_overflow": "spec:FIFO-REQ-01", "h_cnt_bound": "impl"}`)
    to separately track specification-anchored vs implementation-derived properties; missing property
    provenance emits a warning.
    Pass `evidence_dir` ONLY if you explicitly want to archive JSON snapshots & traces to disk
    (default None leaves zero local log files). `cleanup_temp_traces` defaults to False so report
    generation never silently deletes counterexample evidence.
    """
    today = datetime.date.today().isoformat()
    verified_binding = False
    reg_summary: Optional[dict[str, Any]] = None
    exported_evidence: Optional[dict[str, Any]] = None

    if run_ids:
        reg_summary = DEFAULT_REGISTRY.summarize_for_report(run_ids, prior_manifests=prior_manifests)
        verified_binding = True
        if evidence_dir:
            exported_evidence = DEFAULT_REGISTRY.export_evidence(
                run_ids, evidence_dir, prior_manifests=prior_manifests
            )

    cleaned = cleanup_all_retained() if cleanup_temp_traces else 0

    eff_frontend = ", ".join(reg_summary["frontends"]) if (reg_summary and reg_summary["frontends"]) else frontend
    eff_cover_max = (
        reg_summary["max_cover_step"]
        if (reg_summary and reg_summary["max_cover_step"] is not None)
        else cover_max_step
    )
    eff_mutation = (
        reg_summary["mutation_summary"]
        if (reg_summary and reg_summary["mutation_summary"])
        else mutation_summary
    )

    spec_count = 0
    impl_count = 0
    for src_tag in (property_sources or {}).values():
        if str(src_tag).strip().lower().startswith("spec"):
            spec_count += 1
        else:
            impl_count += 1

    restored_ids = reg_summary["restored_run_ids"] if reg_summary else []
    restored_note = (
        f" (restored from `prior_manifests`: `{restored_ids}`)" if restored_ids else ""
    )

    lines = [
        f"# Formal Verification Sign-off Report: `{module_name}`",
        "",
        (
            f"> **Evidence Provenance**: results table filled in by the MCP server from its records of "
            f"`run_ids={run_ids}`{restored_note}. Only the listed runs are shown; to re-check a result "
            "independently, re-run the tool on the hashed inputs."
            if verified_binding
            else "> **Evidence Provenance**: UNVERIFIED MANUAL SUMMARY (no `run_ids` supplied — tool verdicts were authored manually and are NOT bound to actual runs!)"
        ),
        "",
        f"- **Date**: {today}",
        f"- **Frontend**: `{eff_frontend}`",
        f"- **Proof Type**: {proof_type}",
        f"- **Bridging Status**: {bridging_status}",
        f"- **Max Cover Step**: {eff_cover_max if eff_cover_max is not None else 'N/A (WARNING: verify non-vacuity!)'}",
        f"- **Mutation Check**: {eff_mutation or 'Not recorded (WARNING: verify assertion strength!)'}",
    ]
    if property_sources:
        lines.append(
            f"- **Property Provenance Breakdown**: {spec_count} specification-anchored (`spec:*`), "
            f"{impl_count} implementation/helper (`impl`)"
        )
    drift = reg_summary["input_drift"] if reg_summary else []
    invalid_runs = reg_summary["invalid_runs"] if reg_summary else []
    warnings: list[str] = []
    if reg_summary and reg_summary["input_hashes"]:
        drifted = {d["file"] for d in drift}
        hash_str = ", ".join(
            f"`{k}`=**differs between runs**" if k in drifted else f"`{k}`=`{v}`"
            for k, v in sorted(reg_summary["input_hashes"].items())
        )
        lines.append(f"- **Input File SHA-256 (16-hex)**: {hash_str}")
    for inv in invalid_runs:
        changed = ", ".join(
            f"`{m['file']}` ({m['before_sha'] or 'missing'} -> {m['after_sha'] or 'deleted'})"
            for m in inv.get("modified_files", [])
        )
        warnings.append(
            f"Invalid run `{inv['run_id']}`: input file(s) changed while the run was executing ({changed}). "
            "Do not use this run as sign-off evidence; re-run on stable files."
        )
        lines.append(f"- **WARNING - {warnings[-1]}**")
    for d in drift:
        vers = "; ".join(f"`{v['sha']}` in {', '.join(v['run_ids'])}" for v in d["versions"])
        warnings.append(
            f"Input drift: `{d['file']}` was not the same file content in every listed run ({vers}). "
            "Runs on different versions do not support one another (for example a cover run does not show "
            "that a later, edited harness is non-vacuous). Re-run on the final inputs, or drop the superseded runs."
        )
        lines.append(f"- **WARNING - {warnings[-1]}**")

    ps = property_sources or {}
    unspecified_properties: list[str] = []
    table_lines: list[str] = []
    if verified_binding and reg_summary is not None:
        table_lines.extend(
            [
                "",
                "## 3. Proof & Check Results (from the server's run records)",
                "",
                "| Run ID | Property / Task | Source (`spec`/`impl`) | Mode / Engine | Verdict | Depth / Time |",
                "|---|---|---|---|---|---|",
            ]
        )
        for row in reg_summary["rows"]:
            pname = str(row.get("name", "-"))
            is_prop = bool(row.get("is_property"))
            matched_src = ps.get(pname) or ps.get(pname.split(".")[-1])
            if matched_src:
                src_label = matched_src
            elif is_prop:
                src_label = "unspecified"
                if pname not in unspecified_properties:
                    unspecified_properties.append(pname)
            else:
                src_label = "-"
            # An unlabelled assertion has a generated name; show where it is in the source instead.
            if pname.startswith("$") and row.get("src"):
                pname = f"{pname} @ {row['src']}"
            table_lines.append(
                f"| `{row.get('run_id', '-')}` | {pname} | `{src_label}` | "
                f"{row.get('mode', '-')} | **{row.get('status', '-')}** | {row.get('depth_or_time', '-')} |"
            )
    else:
        table_lines.extend(
            [
                "",
                "## 3. Proof Results (Manual / Unbound)",
                "",
                "| Property / Task | Source (`spec`/`impl`) | Mode / Engine | Depth / Frame | Verdict | Time (s) |",
                "|---|---|---|---|---|---:|",
            ]
        )
        for row in results_table or []:
            pname = str(row.get("name", "-"))
            src_label = row.get("spec_ref") or ps.get(pname) or ps.get(pname.split(".")[-1]) or "unspecified"
            if src_label == "unspecified" and pname not in unspecified_properties:
                unspecified_properties.append(pname)
            table_lines.append(
                f"| {pname} | `{src_label}` | {row.get('engine', '-')} | "
                f"{row.get('depth', '-')} | **{row.get('verdict', '-')}** | {row.get('elapsed_sec', '-')} |"
            )

    if unspecified_properties:
        sample = ", ".join(f"`{p}`" for p in unspecified_properties[:8])
        more = f" (+{len(unspecified_properties) - 8} more)" if len(unspecified_properties) > 8 else ""
        warnings.append(
            f"Property provenance unspecified for {len(unspecified_properties)} property row(s): {sample}{more}. "
            "Pass `property_sources` mapping each assertion to `spec:<REQ>` or `impl` so reviewers can distinguish "
            "specification checks from implementation helpers."
        )
        lines.append(f"- **WARNING - {warnings[-1]}**")

    if exported_evidence:
        lines.append(f"- **Exported Evidence Archive**: `{exported_evidence['manifest']}`")

    lines.extend(
        [
            "",
            "## 1. Parameters & Extrapolation to Production",
            f"- **Verified Parameters**: `{parameters_used}`",
            f"- **Extrapolation Argument**: {production_extrapolation}",
            "",
            "## 2. Assumptions, Cutpoints & Stand-in Models",
            "- **Assumptions**:",
        ]
    )
    for a in assumptions or ["(none)"]:
        lines.append(f"  - {a}")
    lines.append("- **Cutpoints**:")
    for c in cutpoints or ["(none)"]:
        lines.append(f"  - `{c}`")
    lines.append("- **Stand-in Formal Models (IP / memory / FIFO)**:")
    for m in formal_models or ["(none)"]:
        lines.append(f"  - `{m}`")
    lines.extend(table_lines)

    return {
        "ok": True,
        "verified_from_registry": verified_binding,
        "bound_run_ids": list(run_ids or []),
        "restored_run_ids": restored_ids,
        "input_hashes": reg_summary["input_hashes"] if reg_summary else {},
        "input_drift": drift,
        "invalid_runs": invalid_runs,
        "unspecified_properties": unspecified_properties,
        "warnings": warnings,
        "exported_evidence": exported_evidence,
        "cleaned_temp_dirs": cleaned,
        "report_markdown": "\n".join(lines) + "\n",
    }


# ---------------------------------------------------------------------------------------------
# MCP Resources: expose the rtl-fpv-workflow skill & reference guides to any MCP client
# (works both from a source checkout and from a pip/uvx-installed wheel).
# ---------------------------------------------------------------------------------------------
def _read_skill_doc(rel_path: str) -> str:
    candidates = (
        PACKAGE_ROOT / "skills" / "rtl-fpv-workflow" / rel_path,
        Path(__file__).resolve().parent / "_skill_data" / rel_path,
    )
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise FileNotFoundError(f"Bundled skill document not found: {rel_path}")


@mcp.resource(
    "ai4fpv://skill/rtl-fpv-workflow",
    name="rtl-fpv-workflow",
    title="AI4FPV RTL Formal Verification Workflow (SKILL.md)",
    description="Core rules and end-to-end workflow for RTL FPV, SEC, mutation checks, and sign-off.",
    mime_type="text/markdown",
)
def resource_skill_main() -> str:
    return _read_skill_doc("SKILL.md")


@mcp.resource(
    "ai4fpv://skill/references/property-patterns",
    name="property-patterns",
    title="SVA Property & Harness Patterns",
    description="Tested templates for reset guards, handshakes, FIFO data-integrity trackers, probe binding, deadlock, and arbiter fairness.",
    mime_type="text/markdown",
)
def resource_ref_property_patterns() -> str:
    return _read_skill_doc("references/property_patterns.md")


@mcp.resource(
    "ai4fpv://skill/references/solver-escalation",
    name="solver-escalation",
    title="Solver Escalation & K-Induction Triage",
    description="Engine selection matrix, per-property decomposition, deep BMC budgeting, and k-induction helper-invariant triage.",
    mime_type="text/markdown",
)
def resource_ref_solver_escalation() -> str:
    return _read_skill_doc("references/solver_escalation.md")


@mcp.resource(
    "ai4fpv://skill/references/sec-and-bridging",
    name="sec-and-bridging",
    title="Sequential Equivalence Checking (SEC) & Hardware Bridging",
    description="RTL-vs-RTL and RTL-vs-netlist SEC options, custom miters, primitive coverage, and synthesis bridging.",
    mime_type="text/markdown",
)
def resource_ref_sec_and_bridging() -> str:
    return _read_skill_doc("references/sec_and_bridging.md")


@mcp.resource(
    "ai4fpv://skill/references/certificate",
    name="certificate",
    title="Inductive Invariant Certificates (fv_verify_certificate)",
    description="How to write 1-inductive SMT-LIB certificates for hard properties, signal naming, and CTI iteration.",
    mime_type="text/markdown",
)
def resource_ref_certificate() -> str:
    return _read_skill_doc("references/certificate.md")


@mcp.resource(
    "ai4fpv://skill/references/signoff",
    name="signoff",
    title="Mutation Quality Gate & Sign-off Reports",
    description="Targeted and random mutation sanity checks, input drift auditing, and trustworthy sign-off reporting.",
    mime_type="text/markdown",
)
def resource_ref_signoff() -> str:
    return _read_skill_doc("references/signoff.md")


# ---------------------------------------------------------------------------------------------
# MCP Prompts: reusable prompt workflows for common formal verification tasks.
# ---------------------------------------------------------------------------------------------
@mcp.prompt(
    name="fpv_verify_rtl",
    title="Verify RTL Module End-to-End",
    description="Run the full AI4FPV formal verification flow (analyze -> cover -> BMC -> unbounded proof -> mutation -> report).",
)
def prompt_verify_rtl(files: str, top: str, spec_summary: str = "") -> str:
    spec_block = f"\nSpecification requirements to verify:\n{spec_summary.strip()}\n" if spec_summary.strip() else ""
    return (
        f"Formally verify RTL module `{top}` from files: {files}.{spec_block}\n"
        "Follow the AI4FPV workflow (`ai4fpv://skill/rtl-fpv-workflow`):\n"
        "1. Call `fv_env_check()` and `fv_analyze_design` first; check FF counts, missing modules, and semantic hazards.\n"
        "2. Write a standalone harness `fv_<top>.sv` (never modify DUT RTL; observe internals with `probes`/`post_mem_probes`).\n"
        "3. Run `fv_run_sby(mode='cover')` first and confirm every scenario is reachable; record `max_cover_step`.\n"
        "4. Run `fv_run_sby(mode='bmc', depth > max_cover_step)` (use `background=True` for runs that may exceed ~20 min).\n"
        "5. Escalate to unbounded proofs with `fv_prove_per_property`; triage any CEX via `fv_inspect_cex`.\n"
        "6. Run a mutation sanity check (`fv_check_mutation`) and generate a registry-bound report (`fv_generate_report`)."
    )


@mcp.prompt(
    name="fpv_triage_cex",
    title="Triage Formal Counterexample Trace",
    description="Inspect a BMC or k-induction VCD trace and determine whether it is an RTL bug, missing env assume, or unreachable induction state.",
)
def prompt_triage_cex(vcd_path: str, signals: str = "") -> str:
    sig_hint = f" Focus on signals: {signals}." if signals.strip() else ""
    return (
        f"Inspect counterexample waveform `{vcd_path}` with `fv_inspect_cex`.{sig_hint}\n"
        "Read `trace_type`, `step_0_state`, and (if present) `step_0_constant_signals`:\n"
        "- If `bmc_cex`: trace is reachable from reset. Determine if it is an RTL defect, a buggy assertion, or a missing documented environment assumption (re-run cover after adding any `assume`).\n"
        "- If `k_induction_cex`: state in one sentence why step 0 is unreachable from reset, propose a helper invariant as an `assert` (`h_*`, NEVER `assume`) that is false at step 0, and re-run."
    )


@mcp.prompt(
    name="fpv_run_sec",
    title="Run Sequential Equivalence Checking (SEC)",
    description="Prove sequential equivalence between two RTL versions or between RTL and a synthesized gate-level netlist.",
)
def prompt_run_sec(gold_files: str, gate_files: str, top_module: str, netlist: bool = False) -> str:
    tool = "fv_run_sec_netlist" if netlist else "fv_run_sec_rtl"
    return (
        f"Run sequential equivalence checking for `{top_module}` using `{tool}`:\n"
        f"- Gold / RTL files: {gold_files}\n"
        f"- Gate / Netlist files: {gate_files}\n"
        "Consult `ai4fpv://skill/references/sec-and-bridging` for reset/clock/valid-qualified output options and custom miters. "
        "Verify `actual_miter_mode`, `equivalence_semantics`, and `warnings`; if `NOT_EQUIVALENT`, inspect the returned CEX VCD with `fv_inspect_cex`."
    )


@mcp.prompt(
    name="fpv_prove_with_certificate",
    title="Prove Hard Property with Inductive Certificate",
    description="Draft and verify a 1-inductive SMT-LIB invariant certificate when automated IC3/PDR engines time out.",
)
def prompt_prove_with_certificate(files: str, top: str, property_name: str) -> str:
    return (
        f"Prove assertion `{property_name}` in `{top}` ({files}) via `fv_verify_certificate`.\n"
        "Read `ai4fpv://skill/references/certificate` first, then:\n"
        f"1. Inspect the RTL registers, counters, queues, and phase relations in the cone of `{property_name}`.\n"
        "2. Write a `.smt2` certificate using only `define-fun` predicates (no `assert`/`declare-fun`).\n"
        "3. Run `fv_verify_certificate`, iterate on any failed obligation (initiation / target / consecution) using the returned counterexample values, and verify the invariant is non-empty."
    )


def main() -> None:
    import argparse
    import sys

    from . import __version__

    parser = argparse.ArgumentParser(
        prog="fpv-mcp",
        description="AI4FPV: Deterministic RTL Formal Verification MCP Server (stdio transport).",
    )
    parser.add_argument("--version", action="version", version=f"fpv-mcp {__version__}")
    parser.parse_args(sys.argv[1:])
    mcp.run()


if __name__ == "__main__":
    main()
