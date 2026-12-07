"""In-memory Run Registry that lets a report be filled in from the server's own run records.

Respects the local-PC zero-junk-files constraint by keeping run records in process memory
by default (zero disk writes) while allowing explicit export to an `evidence_dir` on demand.

What this does and does not give: within one server session, a report built from `run_ids`
cannot carry a verdict the tools did not produce for those runs. It is NOT tamper-evident:
records vanish when the server restarts, the report is editable text, and the caller chooses
which runs to list.
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import shutil
import threading
from pathlib import Path
from typing import Any, Optional, Sequence

from .config import DEFAULT_CONFIG, FPVConfig


def hash_input_paths(files: Sequence[str | Path]) -> list[dict[str, str]]:
    """SHA-256 digests (first 16 hex chars) of the existing input files, one entry per distinct path.

    Entries are identified by resolved path, not by file name: the gold and gate files of an
    equivalence check usually share a name, and keyed by name one would silently replace the other.
    """
    seen: set[str] = set()
    entries: list[dict[str, str]] = []
    for f in files or ():
        try:
            p = Path(f).resolve()
        except OSError:
            continue
        key = os.path.normcase(str(p))
        if key in seen or not p.is_file():
            continue
        seen.add(key)
        h = hashlib.sha256()
        try:
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
        except OSError:
            continue
        entries.append({"path": str(p), "sha": h.hexdigest()[:16]})
    return entries


def display_names(paths: Sequence[str]) -> dict[str, str]:
    """Shortest trailing part of each path that tells it apart: the file name unless two files share it."""
    parts = {p: Path(p).parts for p in paths}
    depth = {p: 1 for p in paths}
    while True:
        names = {p: "/".join(parts[p][-depth[p] :]) for p in paths}
        owners: dict[str, list[str]] = {}
        for p, n in names.items():
            owners.setdefault(os.path.normcase(n), []).append(p)
        grow = [p for ps in owners.values() if len(ps) > 1 for p in ps if depth[p] < len(parts[p])]
        if not grow:
            return names
        for p in grow:
            depth[p] += 1


def hash_input_files(files: Sequence[str | Path]) -> dict[str, str]:
    """`{name: digest}` for the existing input files; same-named files are told apart by their directory."""
    entries = hash_input_paths(files)
    names = display_names([e["path"] for e in entries])
    return {names[e["path"]]: e["sha"] for e in entries}


def compute_input_digest(entries: Sequence[dict[str, str]]) -> Optional[str]:
    """Single 16-hex-char digest summarizing all hashed input files (path + file sha)."""
    if not entries:
        return None
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: os.path.normcase(x["path"])):
        h.update(os.path.normcase(e["path"]).encode("utf-8"))
        h.update(b"\0")
        h.update(e["sha"].encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()[:16]


def _norm_config(params: Optional[dict[str, Any]], defines: Optional[Sequence[str]]) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    norm_params = tuple(sorted((str(k), str(v)) for k, v in (params or {}).items()))
    norm_defines = tuple(sorted({str(d).strip() for d in (defines or ()) if str(d).strip()}))
    return norm_params, norm_defines


def _sby_status_label(res: dict[str, Any]) -> str:
    """Report label for an SBY run: the engine status, qualified when the task declared `expect`."""
    status = str(res.get("status", "UNKNOWN"))
    expected = str(res.get("expected_status") or "pass")
    met = res.get("expectation_met")
    if expected == "pass" or met is None:
        return status
    return f"{status} (expected: {expected})" if met else f"{status} (UNEXPECTED: task declared expect {expected})"


class RunRegistry:
    """Thread-safe in-memory store of real MCP verification tool invocations."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._records: dict[str, dict[str, Any]] = {}

    def record(
        self,
        tool: str,
        *,
        result: dict[str, Any],
        input_files: Sequence[str | Path] = (),
        metadata: Optional[dict[str, Any]] = None,
        config: FPVConfig = DEFAULT_CONFIG,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            short_tool = tool.removeprefix("fv_")
            run_id = f"run_{self._seq:04d}_{short_tool}"
            entries = hash_input_paths(input_files)
            names = display_names([e["path"] for e in entries])
            digest = compute_input_digest(entries)
            rec = {
                "run_id": run_id,
                "tool": tool,
                "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "oss_cad_dir": str(config.oss_cad_dir) if config.oss_cad_dir else None,
                "input_files": entries,
                "input_hashes": {names[e["path"]]: e["sha"] for e in entries},
                "input_digest": digest,
                "metadata": copy.deepcopy(metadata or {}),
                "result": copy.deepcopy(result),
            }
            self._records[run_id] = rec
            return {
                "run_id": run_id,
                "input_digest": digest,
                "input_file_count": len(entries),
            }

    def append_warning(self, run_id: str, warning: str) -> None:
        with self._lock:
            rec = self._records.get(run_id)
            if rec is not None:
                rec["result"].setdefault("warnings", []).append(warning)

    def prior_cover_summary(
        self,
        input_digest: Optional[str],
        *,
        top: Optional[str] = None,
        params: Optional[dict[str, Any]] = None,
        defines: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        """Check whether this session already recorded a `mode='cover'` PASS on the same inputs."""
        if not input_digest:
            return {"any_cover_pass": False, "same_config_max_cover_step": None}
        want_cfg = _norm_config(params, defines)
        any_pass = False
        same_cfg_max: Optional[int] = None
        with self._lock:
            for rec in self._records.values():
                if rec.get("tool") != "fv_run_sby" or rec.get("input_digest") != input_digest:
                    continue
                res = rec.get("result") or {}
                if res.get("mode") != "cover" or res.get("status") != "PASS":
                    continue
                meta = rec.get("metadata") or {}
                if top and meta.get("top") and meta.get("top") != top:
                    continue
                any_pass = True
                rec_cfg = _norm_config(meta.get("params"), meta.get("defines"))
                if rec_cfg == want_cfg and res.get("max_cover_step") is not None:
                    step = int(res["max_cover_step"])
                    same_cfg_max = step if same_cfg_max is None else max(same_cfg_max, step)
        return {"any_cover_pass": any_pass, "same_config_max_cover_step": same_cfg_max}

    def get(self, run_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            rec = self._records.get(run_id)
            return copy.deepcopy(rec) if rec is not None else None

    def list_ids(self) -> list[str]:
        with self._lock:
            return list(self._records.keys())

    def summarize_for_report(self, run_ids: Sequence[str]) -> dict[str, Any]:
        """Extract report rows, cover depth, mutation & SEC facts from recorded runs."""
        missing = []
        records: list[dict[str, Any]] = []
        for rid in run_ids:
            rec = self.get(rid)
            if rec is None:
                missing.append(rid)
            else:
                records.append(rec)
        if missing:
            raise KeyError(f"Unknown run_id(s) not found in current MCP session registry: {missing}")

        rows: list[dict[str, Any]] = []
        frontends: list[str] = []
        max_cover_step: Optional[int] = None
        mutation_notes: list[str] = []
        trace_paths: list[str] = []
        trace_entries: list[dict[str, str]] = []
        # Per input file (by path): every digest seen, and which runs saw it. A file with more than
        # one digest was edited between the listed runs, so those runs checked different designs.
        versions: dict[str, dict[str, list[str]]] = {}
        shown_path: dict[str, str] = {}

        for rec in records:
            rid = rec["run_id"]
            tool = rec["tool"]
            res = rec["result"]
            for entry in rec.get("input_files", []):
                key = os.path.normcase(entry["path"])
                shown_path.setdefault(key, entry["path"])
                versions.setdefault(key, {}).setdefault(entry["sha"], []).append(rid)
            fe = res.get("frontend")
            if fe and fe not in frontends:
                frontends.append(str(fe))
            for tp in res.get("trace_files", []) or []:
                if tp not in trace_paths:
                    trace_paths.append(tp)
                trace_entries.append({"run_id": rid, "path": tp})

            if tool == "fv_run_sby":
                mode = res.get("mode", "sby")
                if mode == "cover" and res.get("max_cover_step") is not None:
                    mcs = int(res["max_cover_step"])
                    max_cover_step = mcs if max_cover_step is None else max(max_cover_step, mcs)
                rows.append(
                    {
                        "run_id": rid,
                        "name": f"sby:{mode} ({res.get('engine', '')})",
                        "mode": mode,
                        "status": _sby_status_label(res),
                        "depth_or_time": f"depth={res.get('depth', '-')}, {res.get('elapsed_sec', '-')}s",
                    }
                )
            elif tool == "fv_prove_per_property":
                for p in res.get("properties", []):
                    rows.append(
                        {
                            "run_id": rid,
                            "name": p.get("property") or p.get("name") or f"prop_{p.get('index')}",
                            "src": p.get("src"),
                            "mode": p.get("engine_used", "abc pdr")
                            + (" (proved assertions as constraints)" if p.get("reuse_round") else ""),
                            "status": p.get("verdict", "UNKNOWN"),
                            "depth_or_time": f"{p.get('elapsed_sec', '-')}s"
                            + (f" (cex@{p['cex_frame']})" if p.get("cex_frame") is not None else ""),
                        }
                    )
            elif tool == "fv_verify_certificate":
                status = res.get("status") or ("ERROR" if not res.get("ok", True) else "UNKNOWN")
                detail = res.get("failed_obligation")
                rows.append(
                    {
                        "run_id": rid,
                        "name": res.get("property") or "certificate",
                        "src": res.get("src"),
                        "mode": f"certificate `{res.get('invariant', '?')}` + {len(res.get('step_lemmas') or [])} "
                        f"step lemma(s), {res.get('solver', 'smt')}",
                        "status": status + (f" (at: {detail})" if detail and status != "PROVED" else ""),
                        "depth_or_time": f"warmup={res.get('warmup', '-')}, {res.get('elapsed_sec', '-')}s",
                    }
                )
            elif tool in ("fv_run_sec_rtl", "fv_run_sec_netlist"):
                sem = res.get("equivalence_semantics") or res.get("method", "sec")
                auto_tag = " + auto-synplify" if res.get("auto_synthesized") else ""
                rows.append(
                    {
                        "run_id": rid,
                        "name": f"{tool.removeprefix('fv_')}:{res.get('top_module') or res.get('miter_top') or ''}",
                        "mode": f"{res.get('method', 'sec')} [{sem}]{auto_tag}",
                        "status": res.get("verdict", "UNKNOWN"),
                        "depth_or_time": f"{res.get('elapsed_sec', '-')}s"
                        + (f" (cex@{res['cex_frame']})" if res.get("cex_frame") is not None else ""),
                    }
                )
            elif tool == "fv_run_synplify":
                rows.append(
                    {
                        "run_id": rid,
                        "name": f"synplify:{res.get('top', '')}",
                        "mode": f"synplify ({res.get('mode', 'compile')})",
                        "status": "PASS" if res.get("ok") else "ERROR",
                        "depth_or_time": f"latches={res.get('inferred_latch_count', 0)}, "
                        f"warnings={res.get('warning_count', 0)}, {res.get('elapsed_sec', '-')}s",
                    }
                )
            elif tool == "fv_check_mutation":
                if "detection_rate_pct" in res:
                    mutation_notes.append(
                        f"[{rid}] random: caught={res.get('caught')}/{res.get('sampled_mutations')} "
                        f"({res.get('detection_rate_pct')}%, baseline={res.get('baseline_status', res.get('verdict'))})"
                    )
                    rows.append(
                        {
                            "run_id": rid,
                            "name": f"mutation:random({res.get('target_module', '')})",
                            "mode": f"abc bmc3 (depth={res.get('bmc_depth', '-')})",
                            "status": res.get("verdict") or f"{res.get('detection_rate_pct', 0)}%",
                            "depth_or_time": f"caught={res.get('caught')}, escaped={res.get('escaped')}",
                        }
                    )
                else:
                    mutation_notes.append(
                        f"[{rid}] targeted: caught={res.get('caught')}/{res.get('total_mutations')} "
                        f"(ok={res.get('ok')}, baseline={res.get('baseline_status', res.get('verdict'))})"
                    )
                    rows.append(
                        {
                            "run_id": rid,
                            "name": "mutation:targeted",
                            "mode": "sby",
                            "status": "PASS" if res.get("ok") else (res.get("verdict") or "FAIL"),
                            "depth_or_time": f"caught={res.get('caught')}/{res.get('total_mutations')}",
                        }
                    )

        names = display_names(list(shown_path.values()))
        all_hashes: dict[str, str] = {}
        input_drift: list[dict[str, Any]] = []
        for key, by_sha in versions.items():
            name = names[shown_path[key]]
            all_hashes[name] = list(by_sha)[-1]  # the digest of the latest listed run
            if len(by_sha) > 1:
                input_drift.append(
                    {
                        "file": name,
                        "path": shown_path[key],
                        "versions": [{"sha": sha, "run_ids": rids} for sha, rids in by_sha.items()],
                    }
                )

        return {
            "records": records,
            "rows": rows,
            "frontends": frontends,
            "max_cover_step": max_cover_step,
            "mutation_summary": "; ".join(mutation_notes) if mutation_notes else None,
            "input_hashes": all_hashes,
            "input_drift": input_drift,
            "trace_paths": trace_paths,
            "trace_entries": trace_entries,
        }

    def export_evidence(self, run_ids: Sequence[str], evidence_dir: str | Path) -> dict[str, Any]:
        """Explicitly persist run JSON snapshots & available trace files to a user-chosen directory.

        Traces are organized into per-run subdirectories (`<evidence_dir>/<run_id>/<filename>`) so
        multiple runs producing identically named files (e.g., `trace0.vcd`) never overwrite each other.
        """
        summary = self.summarize_for_report(run_ids)
        dst_dir = Path(evidence_dir).resolve()
        dst_dir.mkdir(parents=True, exist_ok=True)
        copied_traces: list[str] = []
        exported_traces: dict[str, list[str]] = {}
        for entry in summary["trace_entries"]:
            rid = entry["run_id"]
            src = Path(entry["path"])
            if not (src.exists() and src.is_file()):
                continue
            run_dir = dst_dir / rid
            run_dir.mkdir(parents=True, exist_ok=True)
            dst = run_dir / src.name
            if dst.exists():
                stem, suf = src.stem, src.suffix
                idx = 1
                while (run_dir / f"{stem}_{idx}{suf}").exists():
                    idx += 1
                dst = run_dir / f"{stem}_{idx}{suf}"
            shutil.copy2(src, dst)
            copied_traces.append(str(dst))
            exported_traces.setdefault(rid, []).append(f"{rid}/{dst.name}")

        manifest_path = dst_dir / "evidence_manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "exported_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "run_ids": list(run_ids),
                    "input_hashes": summary["input_hashes"],
                    "input_drift": summary["input_drift"],
                    "exported_traces": exported_traces,
                    "runs": summary["records"],
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return {
            "evidence_dir": str(dst_dir),
            "manifest": str(manifest_path),
            "copied_traces": copied_traces,
            "exported_traces": exported_traces,
        }


DEFAULT_REGISTRY = RunRegistry()
