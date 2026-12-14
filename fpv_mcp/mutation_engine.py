"""Mutation quality gates: targeted property sanity checks & Yosys mutate coverage."""

from __future__ import annotations

import re
import shutil
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

from .config import DEFAULT_CONFIG, FPVConfig, to_posix_path
from .runner import cleanup_workdir, create_isolated_workdir, run_command
from .sby_engine import normalize_property_name, run_sby
from .yosys_utils import build_read_commands


def _matches_assertion(cell: str, expected: str, top: str) -> bool:
    cell = normalize_property_name(cell)
    expected = normalize_property_name(expected)
    # The AIGER map uses paths relative to the top, whereas SBY can include the top.
    if expected.startswith(top + "."):
        return cell == expected or f"{top}.{cell}" == expected
    return cell == expected or cell.endswith("." + expected)


def check_targeted_mutations(
    files: Sequence[str | Path],
    top: str,
    mutations: Sequence[dict[str, Any]],
    *,
    mode: str = "bmc",
    depth: int = 20,
    engine: str = "smtbmc bitwuzla",
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[Sequence[str | Path]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    async2sync: bool = False,
    multiclock: bool = False,
    timeout_sec: int = 120,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Apply one or more targeted mutations to RTL copies and verify that the formal properties
    CATCH (FAIL on) every mutation. Guards against vacuous passes and weak assertions.

    Each mutation dict expects:
      - name: short identifier
      - file: target RTL filename or path (must match one entry in `files`)
      - find: substring or regex pattern to replace
      - replace: replacement string
      - regex: optional bool (default False)
      - expected_assertion: optional exact assertion label or hierarchical name expected to fail
    """
    src_paths = [Path(f).resolve() for f in files]

    # Step 0 (Fail-Closed Baseline Gate): verify the unmutated design PASSES first.
    baseline_res = run_sby(
        files=src_paths,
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
        timeout_sec=timeout_sec,
        keep_traces=False,
        config=config,
    )
    if baseline_res["status"] != "PASS":
        return {
            "ok": False,
            "verdict": "BASELINE_FAILED",
            "baseline_status": baseline_res["status"],
            "baseline_failed_assertions": baseline_res.get("failed_assertions", []),
            "total_mutations": len(mutations),
            "caught": 0,
            "escaped": 0,
            "results": [],
            "error": (
                f"Unmutated baseline did not PASS (status={baseline_res['status']}). "
                "Fix the baseline design/harness before running targeted mutations."
            ),
        }

    results: list[dict[str, Any]] = []
    by_name = {Path(p.name): p for p in src_paths}

    for idx, mut in enumerate(mutations):
        m_name = str(mut.get("name") or f"mut_{idx + 1}")
        target_spec = str(mut.get("file", ""))
        find_pat = str(mut.get("find", ""))
        repl = str(mut.get("replace", ""))
        is_regex = bool(mut.get("regex", False))
        expected_assert = str(mut.get("expected_assertion") or "").strip()
        path = Path(target_spec)
        target = by_name.get(path) if path.name == target_spec else path.resolve()
        if target is None or target not in src_paths:
            results.append({
                "name": m_name, "verdict": "FILE_NOT_FOUND", "file": target_spec,
                "error": f"Mutation target {target_spec!r} is not in `files`.",
            })
            continue

        text = target.read_text(encoding="utf-8", errors="replace")
        if is_regex:
            new_text, n = re.subn(find_pat, repl, text, count=1)
        else:
            n = 1 if find_pat in text else 0
            new_text = text.replace(find_pat, repl, 1)
        if n == 0:
            results.append({
                "name": m_name, "verdict": "PATTERN_NOT_FOUND", "file": str(target),
                "error": f"Mutation pattern not found: {find_pat!r}",
            })
            continue

        workdir = create_isolated_workdir(f"ai4fpv_mut_{idx}_")
        try:
            mutated_files: list[Path] = []
            for sp in src_paths:
                dst = workdir / sp.name
                if sp == target:
                    dst.write_text(new_text, encoding="utf-8")
                else:
                    shutil.copy2(sp, dst)
                mutated_files.append(dst)

            sby_res = run_sby(
                files=mutated_files,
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
                timeout_sec=timeout_sec,
                keep_traces=False,
                config=config,
            )
            st = sby_res["status"]
            failed_list = sby_res.get("failed_assertions", [])
            if st == "FAIL":
                if expected_assert and not failed_list:
                    verdict = "ASSERTION_UNRESOLVED"
                elif expected_assert:
                    matched = any(_matches_assertion(fa["cell"], expected_assert, top) for fa in failed_list)
                    verdict = "CAUGHT" if matched else "WRONG_ASSERTION_CAUGHT"
                else:
                    verdict = "CAUGHT"
            elif st == "PASS":
                verdict = "ESCAPED"
            else:
                verdict = st
            row: dict[str, Any] = {
                "name": m_name,
                "verdict": verdict,
                "sby_status": st,
                "elapsed_sec": sby_res["elapsed_sec"],
                "failed_assertions": failed_list,
            }
            if expected_assert:
                row["expected_assertion"] = expected_assert
            results.append(row)
        finally:
            cleanup_workdir(workdir)

    caught = sum(1 for r in results if r["verdict"] == "CAUGHT")
    unverified = sum(1 for r in results if r["verdict"] == "CAUGHT" and not r.get("expected_assertion"))
    escaped = sum(1 for r in results if r["verdict"] == "ESCAPED")
    wrong_assert = sum(1 for r in results if r["verdict"] == "WRONG_ASSERTION_CAUGHT")
    return {
        "ok": caught == len(mutations) and len(mutations) > 0,
        "baseline_status": "PASS",
        "total_mutations": len(mutations),
        "caught": caught,
        "unverified_caught": unverified,
        "warnings": [
            f"{unverified} caught mutation(s) had no `expected_assertion`; the intended property was not checked."
        ] if unverified else [],
        "escaped": escaped,
        "wrong_assertion_caught": wrong_assert,
        "results": results,
    }


def _parse_mutation_cmd(mcmd: str) -> dict[str, Any]:
    """Extract structured metadata (src, mode, cell, port, portbit) from a Yosys `mutate` command."""
    def _opt(flag: str) -> Optional[str]:
        m = re.search(rf"(?:^|\s)-{flag}\s+(\S+)", mcmd)
        return m.group(1) if m else None

    return {
        "src": _opt("src") or "(unknown)",
        "mode": _opt("mode") or "",
        "cell": _opt("cell") or "",
        "port": _opt("port") or "",
        "portbit": _opt("portbit") or "",
    }


def check_mutation_coverage(
    files: Sequence[str | Path],
    top: str,
    target_module: str,
    *,
    num_mutations: int = 20,
    seed: int = 1,
    bmc_depth: int = 20,
    mutation_ids: Optional[Sequence[int]] = None,
    details_out: Optional[str | Path] = None,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    aux_files: Optional[Sequence[str | Path]] = None,
    probes: Optional[dict[str, str]] = None,
    post_mem_probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    per_mutant_timeout_sec: int = 30,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """
    Lightweight Yosys-native mutation coverage (inspired by MCY):
      1. Elaborates the formal model once and samples `num_mutations` mutations on `target_module`
         using `yosys mutate -list`.
      2. For each sampled mutant (or only the 1-based `mutation_ids` subset when given), applies
         the mutation (plus any probes/cutpoints) and runs fast ABC BMC (`abc bmc3`) to measure
         whether the existing formal assertions catch it.
      3. Returns every ESCAPED and UNDECIDED mutant in full (untruncated) so every escape can be
         audited, and optionally writes the complete per-mutant JSON report to `details_out`.
    """
    from .yosys_utils import is_aux_data_file

    workdir = create_isolated_workdir("ai4fpv_mutcov_")
    try:
        hdl_files: list[Path] = []
        data_files: list[Path] = [Path(a).resolve() for a in (aux_files or [])]
        for f in files:
            p = Path(f).resolve()
            if is_aux_data_file(p):
                data_files.append(p)
            else:
                hdl_files.append(p)
        for df in data_files:
            if df.exists():
                shutil.copy2(df, workdir / df.name)

        resolved_fe, read_lines = build_read_commands(
            hdl_files,
            top=top,
            frontend=frontend,
            defines=defines,
            include_dirs=include_dirs,
            params=params,
            formal=True,
            config=config,
        )
        base_il = workdir / "base.il"
        mut_list_file = workdir / "mutations.txt"
        mod_list_file = workdir / "modules.json"

        pre_p = [f"connect -set {dst} {src}" for dst, src in (probes or {}).items()]
        pre_p += [f"cutpoint {cp}" for cp in (cutpoints or [])]
        post_p = [f"connect -set {dst} {src}" for dst, src in (post_mem_probes or {}).items()]

        # Step 1: Elaborate and inspect exact module names (handles slang `$...` & `$paramod` names)
        prep_ys = workdir / "prep.ys"
        prep_ys.write_text(
            "\n".join(
                list(read_lines)
                + [
                    f"prep -top {top}",
                    f"write_rtlil {to_posix_path(base_il)}",
                    f"write_json {to_posix_path(mod_list_file)}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        r_prep = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(prep_ys)],
            cwd=workdir,
            timeout_sec=120,
            config=config,
        )
        if r_prep.returncode != 0 or not base_il.exists() or not mod_list_file.exists():
            return {
                "ok": False,
                "stage": "elaborate",
                "frontend": resolved_fe,
                "error": r_prep.combined_output[-3000:],
            }

        import json as _json

        mod_names = list(_json.loads(mod_list_file.read_text(encoding="utf-8")).get("modules", {}).keys())
        resolved_mod = None
        # Pass 1: exact match
        for mn in mod_names:
            if mn.lstrip("\\") == target_module:
                resolved_mod = mn
                break
        # Pass 2: slang parameterized/instance suffix (`sync_fifo$...`) or Yosys `$paramod` suffix
        if resolved_mod is None:
            for mn in mod_names:
                clean_mn = mn.lstrip("\\")
                if (
                    clean_mn.startswith(f"{target_module}$")
                    or clean_mn.endswith(f"\\{target_module}")
                    or (clean_mn.startswith("$paramod") and target_module in clean_mn.split("\\"))
                ):
                    resolved_mod = mn
                    break
        if not resolved_mod:
            return {
                "ok": False,
                "error": f"Target module '{target_module}' not found in elaborated hierarchy. Available: {mod_names}",
            }

        # Yosys selection syntax: escape module name with leading backslash so `$` is literal.
        # Exclude formal verification cells ($assert/$assume/$cover/$check) from mutation targets
        # so inline-assertion modules never mutate the assertions themselves into fake CAUGHT hits.
        sel_mod = resolved_mod if resolved_mod.startswith("\\") else f"\\{resolved_mod}"
        list_ys = workdir / "mut_list.ys"
        list_ys.write_text(
            "\n".join(
                [
                    f"read_rtlil {to_posix_path(base_il)}",
                    (
                        f"select -set mut_targets {sel_mod}/c:* "
                        f"{sel_mod}/t:$assert %d {sel_mod}/t:$assume %d "
                        f"{sel_mod}/t:$cover %d {sel_mod}/t:$check %d"
                    ),
                    f"mutate -list {int(num_mutations)} -seed {int(seed)} -o {to_posix_path(mut_list_file)} @mut_targets",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        r_list = run_command(
            [config.tool_path("yosys"), "-q", "-s", str(list_ys)],
            cwd=workdir,
            timeout_sec=60,
            config=config,
        )
        if r_list.returncode != 0 or not mut_list_file.exists():
            return {
                "ok": False,
                "stage": "mutate_list",
                "frontend": resolved_fe,
                "resolved_module": resolved_mod,
                "error": r_list.combined_output[-3000:],
            }

        mut_cmds = [ln.strip() for ln in mut_list_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not mut_cmds:
            return {
                "ok": False,
                "error": f"No mutations generated for module '{resolved_mod}'. Available modules: {mod_names}",
            }

        selected_ids: list[int]
        if mutation_ids is not None:
            dedup_ids: list[int] = []
            for raw_id in mutation_ids:
                i = int(raw_id)
                if i not in dedup_ids:
                    dedup_ids.append(i)
            if not dedup_ids:
                raise ValueError("`mutation_ids` cannot be empty when specified.")
            bad = [i for i in dedup_ids if i < 1 or i > len(mut_cmds)]
            if bad:
                raise ValueError(
                    f"mutation_ids {bad} out of range 1..{len(mut_cmds)} "
                    f"(num_mutations={num_mutations}, seed={seed})."
                )
            selected_ids = dedup_ids
        else:
            selected_ids = list(range(1, len(mut_cmds) + 1))

        def _export_and_check_aiger(
            label: str,
            mutate_cmd: Optional[str],
            timeout_s: int,
        ) -> tuple[str, int, bool, str]:
            """
            Return (verdict, assert_count, is_trivial_const, detail_msg).
            verdict in {"PASS", "FAIL", "UNDECIDED", "NO_ASSERTIONS"}.
            Uses `delete -output` so regular top-level output ports NEVER become miter POs.
            """
            aig = workdir / f"{label}.aig"
            ywa = workdir / f"{label}.ywa"
            ys = workdir / f"{label}.ys"
            ys_lines = [f"read_rtlil {to_posix_path(base_il)}"]
            if mutate_cmd:
                ys_lines.append(mutate_cmd)
            ys_lines += [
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
                "techmap",
                "opt -fast",
                "dffunmap",
                "setundef -anyseq",
                "aigmap",
                "opt_clean",
                f"write_aiger -zinit -ywmap {to_posix_path(ywa)} {to_posix_path(aig)}",
            ]
            ys.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")
            try:
                r1 = run_command(
                    [config.tool_path("yosys"), "-q", "-s", str(ys)],
                    cwd=workdir,
                    timeout_sec=timeout_s,
                    config=config,
                )
                if r1.returncode != 0 or not aig.exists() or not ywa.exists():
                    return "UNDECIDED", 0, False, r1.combined_output[-800:]

                ywa_data = _json.loads(ywa.read_text(encoding="utf-8"))
                n_asserts = len(ywa_data.get("asserts", []))
                if n_asserts == 0:
                    return "NO_ASSERTIONS", 0, True, "No active assertions in AIGER."

                r2 = run_command(
                    [
                        config.tool_path("yosys-abc"),
                        "-c",
                        f"read_aiger {to_posix_path(aig)}; fold; print_stats; bmc3 -F {int(bmc_depth)}",
                    ],
                    cwd=workdir,
                    timeout_sec=timeout_s,
                    config=config,
                )
                out = r2.combined_output
                is_zero_cone = bool(re.search(r"lat\s*=\s*0\s+and\s*=\s*0", out))
                if re.search(r"Output \d+ of miter .* was asserted", out):
                    return "FAIL", n_asserts, is_zero_cone, out[-400:]
                if is_zero_cone or "Does not work for combinational networks" in out:
                    r_sat = run_command(
                        [
                            config.tool_path("yosys-abc"),
                            "-c",
                            f"read_aiger {to_posix_path(aig)}; fold; sat",
                        ],
                        cwd=workdir,
                        timeout_sec=min(timeout_s, 30),
                        config=config,
                    )
                    sat_out = r_sat.combined_output
                    if "SATISFIABLE" in sat_out and "UNSATISFIABLE" not in sat_out:
                        return "FAIL", n_asserts, is_zero_cone, sat_out[-400:]
                    if "UNSATISFIABLE" in sat_out:
                        return "PASS", n_asserts, is_zero_cone, sat_out[-400:]
                    return "UNDECIDED", n_asserts, is_zero_cone, sat_out[-400:]
                if r2.timed_out or r2.returncode != 0:
                    return "UNDECIDED", n_asserts, is_zero_cone, out[-400:]
                return "PASS", n_asserts, is_zero_cone, ""
            finally:
                aig.unlink(missing_ok=True)
                ywa.unlink(missing_ok=True)

        # Step 1.5 (Fail-Closed Baseline Gate): confirm unmutated baseline has assertions and PASSES.
        base_verdict, base_asserts, base_trivial, base_msg = _export_and_check_aiger(
            "baseline", None, max(60, int(per_mutant_timeout_sec))
        )
        if base_verdict == "NO_ASSERTIONS":
            return {
                "ok": False,
                "verdict": "NO_ACTIVE_ASSERTIONS",
                "engine": "abc bmc3",
                "frontend": resolved_fe,
                "target_module": target_module,
                "bmc_depth": bmc_depth,
                "sampled_mutations": 0,
                "caught": 0,
                "escaped": 0,
                "undecided": 0,
                "detection_rate_pct": 0.0,
                "error": "No active assertions found in harness; mutation coverage cannot be computed.",
            }
        if base_verdict != "PASS":
            return {
                "ok": False,
                "verdict": "BASELINE_FAILED",
                "baseline_status": base_verdict,
                "engine": "abc bmc3",
                "frontend": resolved_fe,
                "target_module": target_module,
                "bmc_depth": bmc_depth,
                "sampled_mutations": 0,
                "caught": 0,
                "escaped": 0,
                "undecided": 0,
                "detection_rate_pct": 0.0,
                "error": (
                    f"Unmutated baseline did not pass ABC BMC (status={base_verdict}). "
                    f"Fix the baseline design/harness before measuring mutation coverage. {base_msg}"
                ),
            }

        caught = 0
        escaped = 0
        undecided = 0
        escaped_by_src: Counter[str] = Counter()
        details: list[dict[str, Any]] = []
        escaped_details: list[dict[str, Any]] = []
        undecided_details: list[dict[str, Any]] = []

        for idx in selected_ids:
            mcmd = mut_cmds[idx - 1]
            meta = _parse_mutation_cmd(mcmd)
            src_loc = meta["src"]

            m_verdict, _na, _triv, m_msg = _export_and_check_aiger(
                f"m_{idx}", mcmd, per_mutant_timeout_sec
            )
            entry: dict[str, Any] = {
                "id": idx,
                "verdict": "UNDECIDED",
                "src": src_loc,
                "mode": meta["mode"],
                "cell": meta["cell"],
                "port": meta["port"],
                "portbit": meta["portbit"],
                "mutation": mcmd,
            }
            if m_verdict == "FAIL":
                entry["verdict"] = "CAUGHT"
                caught += 1
            elif m_verdict == "PASS":
                entry["verdict"] = "ESCAPED"
                escaped += 1
                escaped_by_src[src_loc] += 1
                escaped_details.append(entry)
            else:
                entry["verdict"] = "UNDECIDED"
                if m_msg:
                    entry["detail"] = m_msg[-300:]
                undecided += 1
                undecided_details.append(entry)

            details.append(entry)

        decided = caught + escaped
        cov_pct = round(100.0 * caught / decided, 1) if decided else 0.0
        warnings: list[str] = []
        if base_trivial:
            warnings.append(
                "All harness assertions simplified to constant true (lat=0, and=0) on the baseline; "
                "assertions appear vacuous/tautological."
            )

        details_file: Optional[str] = None
        if details_out:
            out_p = Path(details_out).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(
                _json.dumps(
                    {
                        "target_module": target_module,
                        "resolved_module": resolved_mod,
                        "seed": seed,
                        "num_mutations": num_mutations,
                        "total_listed_mutations": len(mut_cmds),
                        "selected_mutation_ids": selected_ids if mutation_ids is not None else None,
                        "bmc_depth": bmc_depth,
                        "caught": caught,
                        "escaped": escaped,
                        "undecided": undecided,
                        "detection_rate_pct": cov_pct,
                        "escaped_by_source": [
                            {"src": k, "escaped_count": v} for k, v in escaped_by_src.most_common()
                        ],
                        "escaped_details": escaped_details,
                        "undecided_details": undecided_details,
                        "all_details": details,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
                encoding="utf-8",
            )
            details_file = str(out_p)

        sample_cap = 30
        out: dict[str, Any] = {
            "ok": True,
            "baseline_status": "PASS",
            "baseline_active_assertions": base_asserts,
            "baseline_assertions_trivial": base_trivial,
            "warnings": warnings,
            "engine": "abc bmc3",
            "frontend": resolved_fe,
            "target_module": target_module,
            "bmc_depth": bmc_depth,
            "seed": seed,
            "total_listed_mutations": len(mut_cmds),
            "sampled_mutations": len(selected_ids),
            "caught": caught,
            "escaped": escaped,
            "undecided": undecided,
            "detection_rate_pct": cov_pct,
            "note": (
                "Detection rate is caught / (caught + escaped); undecided mutants are excluded. "
                "Every ESCAPED and UNDECIDED mutant is returned untruncated in `escaped_details` / `undecided_details` "
                "(re-run any subset via `mutation_ids=[...]` with the same `num_mutations` and `seed`)."
            ),
            "escaped_by_source": [
                {"src": k, "escaped_count": v} for k, v in escaped_by_src.most_common()
            ],
            "escaped_details": escaped_details,
            "undecided_details": undecided_details,
            "sample_details": details[:sample_cap],
            "sample_details_truncated": len(details) > sample_cap,
            "generated_ys": (workdir / "baseline.ys").read_text(encoding="utf-8", errors="replace")
            if (workdir / "baseline.ys").exists()
            else "",
        }
        if mutation_ids is not None:
            out["selected_mutation_ids"] = selected_ids
        if details_file is not None:
            out["details_file"] = details_file
        return out
    finally:
        cleanup_workdir(workdir)
