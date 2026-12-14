---
name: rtl-fpv-workflow
description: >
  End-to-end AI workflow for RTL Formal Verification (FPV), Sequential Equivalence
  Checking (SEC), and Mutation Quality Gates using the AI4FPV MCP server (fpv-mcp, on
  OSS CAD Suite - Yosys/Slang, SymbiYosys, ABC, Bitwuzla/Boolector/Yices/Z3/Pono).
  Use whenever formally verifying Verilog/SystemVerilog RTL, writing or proving SVA
  assertions / assumptions / covers, running BMC or induction, debugging SBY
  counterexamples, running RTL-vs-RTL or RTL-vs-Synplify netlist (.vm) SEC, or checking
  formal assertion quality with mutation. Also triggers on Chinese phrasing such as
  "形式验证"、"形式化验证"、"FPV"、"断言证明"、"写 SVA / 证明断言"、"等价性检查"、
  "等价性验证"、"SEC"、"RTL 和网表是否等价"、"改动前后是否等价"、"反例 / 分析反例波形"、
  "变异检查"、"属性是否空洞"。
  Do NOT use for dynamic simulation (use a simulator skill such as `questasim` if one is
  installed), RTL lint, or static timing analysis.
---

# RTL Formal Verification Workflow (AI4FPV)

**Prove the specified behaviour, not just the assertions already in the RTL.** Answer the requested question; a counterexample search or a single-property proof does not require a full sign-off flow.

## Establish the contract

- Map each requirement to a labelled assertion and relevant trigger. Distinguish `spec:<REQ>` from implementation helpers (`impl`). Identify missing requirements explicitly. Check data and exact timing as well as control: stalled outputs, simultaneous transfers, reset/restart, wrap and boundary conditions.
- Only `assume` documented environment guarantees. For example, `ready -> valid` does **not** mean `valid` is always high. Keep legal idle and stall cycles free. Use an independent reference driven by accepted transactions where possible.
- Run `fv_env_check()` locally. If not ready, report `problems`. Keep `target="local"` and `check_remote=False` unless the user asks for SSH.
- Use `fv_analyze_design` at the intended parameters. Review semantic hazards, latches, missing modules and the property inventory. Check `fv_list_models()` before substituting a model. Include ROM data in `aux_files`.
- Use a standalone harness with explicit reset and guarded `$past`. Bind internals via `probes` / `post_mem_probes`, not DUT edits. Keep `strict_probes=True`; intentional free inputs are ports or `$anyseq`. See `references/property_patterns.md` for templates.

## Choose evidence for the question

**Cover before BMC** is a useful default for new harnesses, not a prerequisite for finding a bug. `fv_run_sby(mode="cover")` witnesses specific triggers. A missed cover may need more depth, different assumptions, or a proof of unreachability. It does not by itself invalidate unrelated properties. A directed or scaled witness is not evidence for a different configuration.

`fv_run_sby(mode="bmc")` checks a finite prefix. Use `depth > max_cover_step` plus the response latency; pass `required_min_depth` to guard the bound. For long SBY jobs use `background=True`, `fv_job_status` and `fv_job_cancel`.

For unbounded proofs choose by structure, not a fixed solver order:

- Independent properties or mixed difficulty: `fv_prove_per_property`. Retry open cones with `reuse_proved=True` only when independently provable helpers can help.
- Related counters, pipeline phases or mutually dependent invariants: `fv_run_sby(mode="prove")` with joint `h_*` assertions. Prove helpers; never assume them. See `references/solver_escalation.md`.
- Known invariant or supplied certificate: `fv_verify_certificate`. Match the target by label, not by a numeric index copied between exports. See `references/certificate.md`.

## Interpret the result

- Read `status`, `expectation_met`, warnings and individual verdicts. An `expect fail` reachability task needs the intended failure. Timeouts, unknowns, cancellations and rejected invariants are not proofs.
- `all_selected_proved` covers only the requested indices. `all_proved` covers all **active** assertions, not the specification. Compare `checked_properties` and `total_properties` with the intended inventory.
- Use `fv_inspect_cex`. For `bmc_cex`, check reset, assumptions and assertion semantics. For `k_induction_cex`, inspect `step_0_state` and `step_0_constant_signals`; an arbitrary starting state need not be reachable. Reproduce the original failure from reset before calling it a bug. If ABC has no verified waveform, retry SMT BMC at `cex_step + 2`.

## Equivalence and sign-off

- Use `fv_run_sec_rtl` or `fv_run_sec_netlist` for equivalence. Inspect `actual_miter_mode`, `equivalence_semantics`, primitive coverage and warnings. Unified clocks do not verify CDC. See `references/sec_and_bridging.md`.
- Before sign-off, run `fv_check_mutation` on a passing baseline with `expected_assertion` for each deliberate defect. Review escapes and undecided cases. Use `fv_generate_report(run_ids=...)` including failures. Review `omitted_run_ids`, input drift and proof scope. State what parameters, cutpoints, stand-ins and synthesis checks do **not** establish. See `references/signoff.md`.
