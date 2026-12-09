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

**Thin MCP + strong skill.** Upstream `sby` does the proving; the `fv_*` tools run it in an isolated work directory, parse the result, and return the exact script they executed (`generated_sby` / `generated_ys`) so anyone can re-run it. The tools make each step convenient. This document is what keeps the result meaningful. Each tool's own description lists its parameters; they are not repeated here.

## Rules That Prevent Wrong Conclusions

1. **Cover before BMC.** A BMC `PASS` means nothing until `mode="cover"` shows the scenarios are reachable, and the BMC depth must exceed the deepest cover step (`depth > max_cover_step`; the tool warns automatically when a BMC `PASS` has no prior cover `PASS` on the same files or falls short of the same configuration's `max_cover_step`, and you can also pass `required_min_depth=max_cover_step` explicitly). An unreached cover means an over-constraining `assume` or dead logic: fix that first.
2. **Never `assume` your way out.** Every `assume` must be a real guarantee of the environment. Anything else you need to be true about the design (helper invariants for induction included) is an `assert`, so it gets proved.
3. **An induction counterexample is not a bug by default.** `trace_induct.vcd` starts from an arbitrary state. Find what is unreachable about step 0 and assert that invariant.
4. **Observe internals with `probes` / `post_mem_probes` / `cutpoints`, never by editing the RTL.** Unbound top-level harness wires fail the run by default (`strict_probes=True`); declare intentional free inputs as `input` ports or `$anyseq`.
5. **Read the whole result, not just `status`.**
   - `TIMEOUT`, `UNKNOWN`, `UNDECIDED`, `CANCELLED`, `NOT_PROVED` and a per-property run with `all_proved=False` are not passes.
   - A task declared `expect fail` (reachability) ends with `status="FAIL"` when it succeeds: read `expectation_met`.
   - `engine="abc bmc3"` normally returns a VCD and failing assertion name (AI4FPV works around the upstream `yosys-witness aiw2yw` unmapped-input crash and `aigsmt` signal-mismatch failure automatically). If a dropped unmapped internal free variable prevents verified replay, `fv_run_sby` still returns `FAIL` with `cex_step` (and assertion name from `.ywa` when available) without an unverified VCD — re-run `smtbmc` at `depth=cex_step+2` for the waveform.
6. **A proof holds for the model you proved.** Scaled parameters, cutpoints and stand-in models each need a stated reason why the result carries over. A Yosys proof says nothing about the synthesised hardware until one of the bridging options in `references/signoff.md` is done.
7. **Do not hold a long call open.** A call that stays silent for about 30 minutes is aborted by the client and its result is lost. For anything that may exceed ~20 minutes use `fv_run_sby(..., background=True)`, then `fv_job_status(job_id, wait_sec=600)` and `fv_job_cancel(job_id)`. Calls placed in one message may still be sent one at a time; background jobs overlap regardless. Prefer making the problem shallower over raising `depth` (`references/solver_escalation.md` §4).
8. **Stay local.** Keep `target="local"` and `check_remote=False` unless the user asks for the SSH host.

## Workflow

### Phase 0: Assess the design
1. New session: `fv_env_check()`. If `ready` is false, stop and show the user `problems`: it says how to install or point to the OSS CAD Suite. Do not work around a missing toolchain.
2. `fv_analyze_design(files=[...], top=..., params={...})` with the parameters the harness really uses. Act on what it returns:
   - `semantic_hazards` and inferred latches: resolve or consciously accept each one.
   - `blackbox_modules` / `missing_modules`: use a built-in model if `fv_list_models()` lists one for the module; otherwise write a model or port-level assumptions.
   - `total_ff_bits` / `top_ff_contributors`: decide between a direct proof, parameter scaling, cutpoints, or decomposition (`references/solver_escalation.md` §3).
   - ROM tables read with `$readmemh` go in `aux_files` on every tool.

### Phase 1: Write the harness and properties
A standalone `fv_<module>.sv` with an explicit reset sequence, an `f_past_valid` guard for `$past`, and three layers of properties:
1. **`cover`** for every scenario that matters (each state transition, full/empty, wrap-around, error path).
2. **`assert`** for the safety properties: handshake stability, no overflow/underflow, data integrity, mutual exclusion. "Can the whole system get stuck" is written as a bounded safety property too (stall counter).
3. **Helper invariants**, only when induction needs them; prefix `h_`, and prove them.

Label every assertion and cover (`a_no_overflow: assert (...)`), and note for each whether it comes from the specification or from the implementation. Tested templates are in `references/property_patterns.md`: read it before writing a FIFO tracker, a deadlock check, or anything using probes.

### Phase 2: Escalate solvers, do not brute-force one
1. **Cover:** `fv_run_sby(mode="cover", depth=30)`. Every cover reached; record `max_cover_step`.
2. **BMC:** `fv_run_sby(mode="bmc", depth=max(20, max_cover_step + 5), required_min_depth=max_cover_step)`.
3. **Unbounded, per property:** `fv_prove_per_property(files=[...], top=...)` elaborates once and proves each assertion on its own cone, with automatic fallback engines. Results carry `src` (`file:line`).
4. **What is still open:** helper invariants (`h_*` assertions). With a handful of helpers, re-run with `fv_prove_per_property(..., reuse_proved=True)` so open properties can rest on the helpers that were proved alone; with many helpers, or helpers that only hold together, `fv_run_sby(mode="prove")` first (`references/solver_escalation.md` §2 item 5 has the measured cost). Then parameter scaling or cutpoints.
5. **Known invariant, proof still times out:** check it as a certificate with `fv_verify_certificate` (`references/certificate.md`).

Engine choice, the run-time budget for deep BMC, and state-explosion remedies: `references/solver_escalation.md`.

### Phase 3: Triage counterexamples
`fv_inspect_cex(vcd_path=..., signals=[...])`, then by `trace_type`:
- **`bmc_cex`** is reachable from reset. It is an RTL bug, a wrong assertion, or a missing environment guarantee. Add an `assume` only for a documented guarantee, and re-run cover afterwards.
- **`k_induction_cex`**: see rule 3; look at `step_0_state` and, if present, `step_0_constant_signals`. Say why step 0 cannot be reached from reset before you add an invariant, and check that the invariant is false at step 0 of this trace. In which order to add invariants: `references/solver_escalation.md` §5.

### Phase 4: Equivalence checking
- **RTL vs RTL** (refactoring, state re-encoding): `fv_run_sec_rtl(gold_files=..., gate_files=..., top_module=...)`. A latency change needs a hand-written miter (`method="miter_dprove"`).
- **RTL vs Synplify `.vm`:** `fv_run_sec_netlist(rtl_files=..., synplify_vm_file=..., top_module=...)`. It needs a behavioural model for every primitive in the netlist (built-in ones if `fv_list_models()` shows them, otherwise `extra_prim_files`) and refuses netlists containing hard macros it has no verified model for.
- Check `actual_miter_mode`, `equivalence_semantics` and `warnings` in the result: they state which reset treatment was actually applied. All clocks are tied to one miter clock, so an `EQUIVALENT` verdict says nothing about CDC.

Options, primitive coverage and stub files: `references/sec_and_bridging.md`.

### Phase 5: Sign-off
Mutation gate, semantic bridging, then `fv_generate_report(run_ids=[...], ...)` listing every run on the same inputs, failed ones included. Follow `references/signoff.md`; it also states what the report can and cannot be trusted for.

## References

| Read this | Before you |
|---|---|
| `references/property_patterns.md` | write a harness: reset guard, handshake, FIFO data-integrity tracker, probe-binding rules, system-level deadlock, arbiter fairness (no CDC template exists) |
| `references/solver_escalation.md` | pick an engine, plan a run deeper than ~40 steps or longer than a few minutes, face a large state count, or triage an induction failure |
| `references/sec_and_bridging.md` | run any SEC, or need to argue that a proof applies to the synthesised netlist |
| `references/certificate.md` | call `fv_verify_certificate`: what a certificate may contain, the model's signal names, what each failed obligation means |
| `references/signoff.md` | run mutation checks or generate a report |
