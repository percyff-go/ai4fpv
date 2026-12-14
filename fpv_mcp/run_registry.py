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
import re
import shutil
import threading
import uuid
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


def diff_input_snapshots(
    before: Sequence[dict[str, str]],
    after: Sequence[dict[str, str]],
) -> list[dict[str, Any]]:
    """Compare pre-run and post-run file snapshots; return entries that changed, disappeared, or appeared."""
    b_map = {os.path.normcase(e["path"]): e for e in before}
    a_map = {os.path.normcase(e["path"]): e for e in after}
    all_keys = sorted(set(b_map) | set(a_map))
    if not all_keys:
        return []
    shown = {k: (b_map[k]["path"] if k in b_map else a_map[k]["path"]) for k in all_keys}
    names = display_names(list(shown.values()))
    diffs: list[dict[str, Any]] = []
    for k in all_keys:
        b_sha = b_map[k]["sha"] if k in b_map else None
        a_sha = a_map[k]["sha"] if k in a_map else None
        if b_sha != a_sha:
            diffs.append(
                {
                    "file": names[shown[k]],
                    "path": shown[k],
                    "before_sha": b_sha,
                    "after_sha": a_sha,
                }
            )
    return diffs


def _cover_step(rec: dict[str, Any]) -> Optional[int]:
    res = rec["result"]
    if (
        rec["tool"] == "fv_run_sby" and res.get("mode") == "cover" and res.get("status") == "PASS"
        and res.get("expectation_met") is not False and not rec.get("inputs_modified_during_run")
        and res.get("max_cover_step") is not None
    ):
        return int(res["max_cover_step"])
    return None


def _sby_status_label(res: dict[str, Any]) -> str:
    """Report label for an SBY run: the engine status, qualified when the task declared `expect`."""
    status = str(res.get("status", "UNKNOWN"))
    expected = str(res.get("expected_status") or "pass")
    met = res.get("expectation_met")
    if expected == "pass" or met is None:
        return status
    return f"{status} (expected: {expected})" if met else f"{status} (UNEXPECTED: task declared expect {expected})"


_RUN_SEQ_RE = re.compile(r"^run_(?:[0-9a-f]+_)?(\d+)_")


def _load_records_from_file(path: Path) -> list[dict[str, Any]]:
    """Load run records from either an exported `evidence_manifest.json` or a JSONL registry file."""
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict) and isinstance(data.get("runs"), list):
                return [r for r in data["runs"] if isinstance(r, dict) and r.get("run_id")]
            if isinstance(data, dict) and data.get("run_id"):
                return [data]
        except ValueError:
            pass
    out: list[dict[str, Any]] = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("run_id"):
            out.append(obj)
    return out


class RunRegistry:
    """Thread-safe store of real MCP verification tool invocations.

    Stays purely in-memory by default (zero local disk writes). Set `persist_path` (or env
    `FPV_REGISTRY_PATH` for the default singleton) to append records to a JSONL file so runs
    survive server restarts.
    """

    def __init__(self, persist_path: Optional[str | Path] = None) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._session_tag = uuid.uuid4().hex[:4]
        self._records: dict[str, dict[str, Any]] = {}
        self._persist_path: Optional[Path] = Path(persist_path).expanduser().resolve() if persist_path else None
        if self._persist_path is not None and self._persist_path.is_file():
            self._load_from_disk(self._persist_path)

    @property
    def persist_path(self) -> Optional[Path]:
        return self._persist_path

    def _load_from_disk(self, path: Path) -> None:
        try:
            recs = _load_records_from_file(path)
        except OSError:
            return
        for rec in recs:
            rid = str(rec["run_id"])
            self._records[rid] = rec
            m = _RUN_SEQ_RE.match(rid)
            if m:
                self._seq = max(self._seq, int(m.group(1)))

    def _append_disk(self, rec: dict[str, Any]) -> None:
        if self._persist_path is None:
            return
        try:
            self._persist_path.parent.mkdir(parents=True, exist_ok=True)
            with self._persist_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fh.flush()
        except OSError:
            pass

    def record(
        self,
        tool: str,
        *,
        result: dict[str, Any],
        input_files: Sequence[str | Path] = (),
        pre_input_files: Optional[Sequence[dict[str, str]]] = None,
        metadata: Optional[dict[str, Any]] = None,
        config: FPVConfig = DEFAULT_CONFIG,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            short_tool = tool.removeprefix("fv_")
            run_id = f"run_{self._session_tag}_{self._seq:04d}_{short_tool}"
            if pre_input_files is not None:
                entries = [dict(e) for e in pre_input_files]
                post_entries = hash_input_paths(input_files)
                modified_during_run = diff_input_snapshots(entries, post_entries)
            else:
                entries = hash_input_paths(input_files)
                modified_during_run = []
            names = display_names([e["path"] for e in entries])
            digest = compute_input_digest(entries)

            if modified_during_run:
                changed_desc = ", ".join(
                    f"{d['file']} ({d['before_sha'] or 'missing'} -> {d['after_sha'] or 'deleted'})"
                    for d in modified_during_run
                )
                warn = (
                    f"INVALID EVIDENCE: input file(s) changed while `{tool}` was running: {changed_desc}. "
                    "The recorded input_digest reflects the pre-run snapshot; do not cite this run for "
                    "the post-edit files — re-run after edits finish."
                )
                result.setdefault("warnings", []).append(warn)

            rec: dict[str, Any] = {
                "run_id": run_id,
                "tool": tool,
                "timestamp_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "oss_cad_dir": str(config.oss_cad_dir) if config.oss_cad_dir else None,
                "input_files": entries,
                "input_hashes": {names[e["path"]]: e["sha"] for e in entries},
                "input_digest": digest,
                "inputs_modified_during_run": bool(modified_during_run),
                "valid_evidence": not bool(modified_during_run),
                "metadata": copy.deepcopy(metadata or {}),
                "result": copy.deepcopy(result),
            }
            if modified_during_run:
                rec["inputs_modified_details"] = modified_during_run
            self._records[run_id] = rec
            self._append_disk(rec)
            out: dict[str, Any] = {
                "run_id": run_id,
                "input_digest": digest,
                "input_file_count": len(entries),
            }
            if modified_during_run:
                out["inputs_modified_during_run"] = True
                out["inputs_modified_details"] = modified_during_run
                out["valid_evidence"] = False
            return out

    def append_warning(self, run_id: str, warning: str) -> None:
        with self._lock:
            rec = self._records.get(run_id)
            if rec is not None:
                rec["result"].setdefault("warnings", []).append(warning)
                self._append_disk(rec)

    def prior_cover_summary(
        self,
        input_digest: Optional[str],
        *,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        """A scaled or differently constrained model cannot witness the requested configuration."""
        any_pass = False
        same_cfg_max: Optional[int] = None
        with self._lock:
            for rec in self._records.values():
                if not input_digest or rec.get("input_digest") != input_digest:
                    continue
                step = _cover_step(rec)
                if step is None:
                    continue
                any_pass = True
                if rec.get("metadata") == metadata:
                    same_cfg_max = step if same_cfg_max is None else max(same_cfg_max, step)
        return {"any_cover_pass": any_pass, "same_config_max_cover_step": same_cfg_max}

    def get(self, run_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            rec = self._records.get(run_id)
            return copy.deepcopy(rec) if rec is not None else None

    def list_ids(self) -> list[str]:
        with self._lock:
            return list(self._records.keys())

    def summarize_for_report(
        self,
        run_ids: Sequence[str],
        *,
        prior_manifests: Optional[Sequence[str | Path]] = None,
    ) -> dict[str, Any]:
        """Extract report rows, cover depth, mutation & SEC facts from recorded runs (and optional prior manifests)."""
        external: dict[str, dict[str, Any]] = {}
        for mf in prior_manifests or ():
            mp = Path(mf).resolve()
            if not mp.is_file():
                raise FileNotFoundError(f"Prior manifest file not found: {mp}")
            for rec in _load_records_from_file(mp):
                rid = str(rec["run_id"])
                if rid in external and external[rid].get("input_digest") != rec.get("input_digest"):
                    raise ValueError(
                        f"Conflicting records for run_id '{rid}' across prior_manifests; specify unambiguous manifests."
                    )
                external[rid] = rec

        missing = []
        records: list[dict[str, Any]] = []
        restored_run_ids: list[str] = []
        for rid in run_ids:
            rec = self.get(rid)
            if rec is not None and rid in external:
                ext = external[rid]
                if (
                    ext.get("input_digest") != rec.get("input_digest")
                    or ext.get("timestamp_utc") != rec.get("timestamp_utc")
                ):
                    raise ValueError(
                        f"run_id '{rid}' exists in both the current session and prior_manifests with different content."
                    )
            if rec is None and rid in external:
                rec = copy.deepcopy(external[rid])
                restored_run_ids.append(rid)
            if rec is None:
                missing.append(rid)
            else:
                records.append(rec)
        if missing:
            raise KeyError(
                f"Unknown run_id(s) not found in current MCP session registry"
                f"{' or prior_manifests' if prior_manifests else ''}: {missing}"
            )

        selected = set(run_ids)
        digests = {r["input_digest"] for r in records if r.get("input_digest")}
        with self._lock:
            omitted_run_ids = [
                rid for rid, rec in (external | self._records).items()
                if rid not in selected and rec.get("input_digest") in digests
            ]
        covers = [(r, step) for r in records if (step := _cover_step(r)) is not None]
        scope_warnings: list[str] = []
        if omitted_run_ids:
            scope_warnings.append(
                f"{len(omitted_run_ids)} unlisted run(s) share the same input files and hashes. "
                f"Review for relevant failures or different configurations: {', '.join(omitted_run_ids[:8])}."
            )

        rows: list[dict[str, Any]] = []
        frontends: list[str] = []
        mutation_notes: list[str] = []
        trace_paths: list[str] = []
        trace_entries: list[dict[str, str]] = []
        invalid_runs: list[dict[str, Any]] = []
        # Per input file (by path): every digest seen, and which runs saw it. A file with more than
        # one digest was edited between the listed runs, so those runs checked different designs.
        versions: dict[str, dict[str, list[str]]] = {}
        shown_path: dict[str, str] = {}

        for rec in records:
            rid = rec["run_id"]
            tool = rec["tool"]
            res = rec["result"]
            is_invalid = bool(rec.get("inputs_modified_during_run"))
            inv_suffix = " [INVALID: inputs modified during run]" if is_invalid else ""
            if is_invalid:
                invalid_runs.append(
                    {
                        "run_id": rid,
                        "tool": tool,
                        "modified_files": rec.get("inputs_modified_details", []),
                    }
                )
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

            check_reachability = (
                tool == "fv_prove_per_property" and res.get("properties")
            ) or (
                tool == "fv_run_sby" and res.get("mode") in ("bmc", "prove") and res.get("status") == "PASS"
            )
            if check_reachability and rec.get("metadata") and rec.get("input_digest") and not is_invalid:
                covered_step = max(
                    (step for c, step in covers
                     if c.get("input_digest") == rec["input_digest"] and c.get("metadata") == rec["metadata"]),
                    default=None,
                )
                if covered_step is None:
                    scope_warnings.append(
                        f"`{rid}` has no listed cover PASS with a recorded witness on the same inputs and configuration. "
                        "Check reachability separately."
                    )
                elif res.get("mode") == "bmc" and res.get("depth") is not None and res["depth"] <= covered_step:
                    scope_warnings.append(
                        f"`{rid}` BMC depth {res['depth']} does not reach the matching cover step {covered_step}."
                    )

            if tool == "fv_run_sby":
                mode = res.get("mode", "sby")
                rows.append(
                    {
                        "run_id": rid,
                        "name": f"sby:{mode} ({res.get('engine', '')})",
                        "mode": mode,
                        "status": _sby_status_label(res) + inv_suffix,
                        "depth_or_time": f"depth={res.get('depth', '-')}, {res.get('elapsed_sec', '-')}s",
                        "is_property": False,
                    }
                )
            elif tool == "fv_prove_per_property":
                props = res.get("properties", [])
                if not props:
                    status = res.get("verdict") or ("ERROR" if res.get("error") else "NO_RESULTS")
                    scope_warnings.append(f"`{rid}` returned no property results ({status}); no proof can be claimed.")
                    rows.append({
                        "run_id": rid, "name": "per-property proof", "mode": res.get("stage", "per-property"),
                        "status": status + inv_suffix, "depth_or_time": "-", "is_property": False,
                    })
                elif res.get("total_properties") is not None and len(props) < res["total_properties"]:
                    scope_warnings.append(
                        f"Partial proof scope for `{rid}`: checked {len(props)}/{res['total_properties']} "
                        "active assertions. Unselected assertions have no verdict in this run."
                    )
                for p in props:
                    rows.append(
                        {
                            "run_id": rid,
                            "name": p.get("property") or p.get("name") or f"prop_{p.get('index')}",
                            "src": p.get("src"),
                            "mode": p.get("engine_used", "abc pdr")
                            + (" (proved assertions as constraints)" if p.get("reuse_round") else ""),
                            "status": p.get("verdict", "UNKNOWN") + inv_suffix,
                            "depth_or_time": f"{p.get('elapsed_sec', '-')}s"
                            + (f" (cex@{p['cex_frame']})" if p.get("cex_frame") is not None else ""),
                            "is_property": True,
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
                        "status": status + (f" (at: {detail})" if detail and status != "PROVED" else "") + inv_suffix,
                        "depth_or_time": f"warmup={res.get('warmup', '-')}, {res.get('elapsed_sec', '-')}s",
                        "is_property": True,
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
                        "status": res.get("verdict", "UNKNOWN") + inv_suffix,
                        "depth_or_time": f"{res.get('elapsed_sec', '-')}s"
                        + (f" (cex@{res['cex_frame']})" if res.get("cex_frame") is not None else ""),
                        "is_property": False,
                    }
                )
            elif tool == "fv_run_synplify":
                rows.append(
                    {
                        "run_id": rid,
                        "name": f"synplify:{res.get('top', '')}",
                        "mode": f"synplify ({res.get('mode', 'compile')})",
                        "status": ("PASS" if res.get("ok") else "ERROR") + inv_suffix,
                        "depth_or_time": f"latches={res.get('inferred_latch_count', 0)}, "
                        f"warnings={res.get('warning_count', 0)}, {res.get('elapsed_sec', '-')}s",
                        "is_property": False,
                    }
                )
            elif tool == "fv_check_mutation":
                if "detection_rate_pct" in res:
                    undecided = res.get("undecided", 0)
                    mutation_notes.append(
                        f"[{rid}] random: caught={res.get('caught')}/{res.get('sampled_mutations')} "
                        f"({res.get('detection_rate_pct')}% of decided, undecided={undecided}, "
                        f"baseline={res.get('baseline_status', res.get('verdict'))})"
                        + (" [INVALID]" if is_invalid else "")
                    )
                    rows.append(
                        {
                            "run_id": rid,
                            "name": f"mutation:random({res.get('target_module', '')})",
                            "mode": f"abc bmc3 (depth={res.get('bmc_depth', '-')})",
                            "status": (res.get("verdict") or f"{res.get('detection_rate_pct', 0)}%") + inv_suffix,
                            "depth_or_time": f"caught={res.get('caught')}, escaped={res.get('escaped')}, undecided={undecided}",
                            "is_property": False,
                        }
                    )
                else:
                    unverified = res.get("unverified_caught", 0)
                    status = "PASS" if res.get("ok") else (res.get("verdict") or "FAIL")
                    if unverified:
                        if res.get("ok"):
                            status = "UNVERIFIED_TARGET"
                        scope_warnings.append(
                            f"`{rid}` counted {unverified} caught mutation(s) without an `expected_assertion`."
                        )
                    mutation_notes.append(
                        f"[{rid}] targeted: caught={res.get('caught')}/{res.get('total_mutations')} "
                        f"(ok={res.get('ok')}, baseline={res.get('baseline_status', res.get('verdict'))})"
                        + (" [INVALID]" if is_invalid else "")
                    )
                    rows.append(
                        {
                            "run_id": rid,
                            "name": "mutation:targeted",
                            "mode": "sby",
                            "status": status + inv_suffix,
                            "depth_or_time": f"caught={res.get('caught')}/{res.get('total_mutations')}",
                            "is_property": False,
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
            "max_cover_step": max((step for _, step in covers), default=None),
            "omitted_run_ids": omitted_run_ids,
            "scope_warnings": scope_warnings,
            "mutation_summary": "; ".join(mutation_notes) if mutation_notes else None,
            "input_hashes": all_hashes,
            "input_drift": input_drift,
            "invalid_runs": invalid_runs,
            "restored_run_ids": restored_run_ids,
            "trace_paths": trace_paths,
            "trace_entries": trace_entries,
        }

    def export_evidence(
        self,
        run_ids: Sequence[str],
        evidence_dir: str | Path,
        *,
        prior_manifests: Optional[Sequence[str | Path]] = None,
    ) -> dict[str, Any]:
        """Explicitly persist run JSON snapshots & available trace files to a user-chosen directory.

        Traces are organized into per-run subdirectories (`<evidence_dir>/<run_id>/<filename>`) so
        multiple runs producing identically named files (e.g., `trace0.vcd`) never overwrite each other.
        """
        summary = self.summarize_for_report(run_ids, prior_manifests=prior_manifests)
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
                    "invalid_runs": summary["invalid_runs"],
                    "omitted_run_ids": summary["omitted_run_ids"],
                    "scope_warnings": summary["scope_warnings"],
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


DEFAULT_REGISTRY = RunRegistry(persist_path=os.environ.get("FPV_REGISTRY_PATH") or None)
