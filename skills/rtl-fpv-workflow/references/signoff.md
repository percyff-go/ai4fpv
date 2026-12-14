# Sign-off Gates & Report

Run these three gates, in this order, before calling a block formally verified.

## 1. Mutation Sanity Gate (are the assertions able to fail?)

- **Targeted (required):** `fv_check_mutation(strategy="targeted", mutations=[{"name": "...", "file": "...", "find": "...", "replace": "...", "expected_assertion": "..."}], ...)` with deliberate bugs. Pass the same `probes` / `cutpoints` / `aux_files` / `params` the proof used. The un-mutated baseline must pass (enforced; `BASELINE_FAILED` otherwise). Confirm every mutant is `CAUGHT`.
  - Give `expected_assertion` as an exact, case-sensitive label or hierarchical suffix. `WRONG_ASSERTION_CAUGHT`, `ASSERTION_UNRESOLVED`, missing files and unmatched patterns do not count. Without a target, any assertion failure still counts as caught for compatibility, but `unverified_caught` must be zero for sign-off.
- **Random (for control-heavy or high-criticality blocks):** `fv_check_mutation(strategy="random", target_module=..., num_mutations=20, depth=...)`, then inspect `escaped_details` (returned untruncated with full source line and mutation command; pass `details_out` if you also want the full per-mutant JSON on disk).
  - Set `depth` above the relevant trigger plus response latency. The default of 20 may be too shallow. `detection_rate_pct` excludes `undecided`; give their count separately and do not claim 100% of the sample when some outcomes are unknown.
  - **Classify every escaped mutant before judging the detection rate**, and report the breakdown alongside the raw rate: (a) genuine assertion gap (add an assertion or record the scope gap), (b) functionally equivalent mutant (dead bit, redundant compare under one-hot encoding), (c) out-of-scope / scaled-parameter upper bits (e.g. upper bits of a timer scaled down for BMC — cover them with a parameterized unbounded proof or full-width simulation and cite that cross-coverage), or (d) single-clock clock-polarity flip.
  - To re-check specific escaped mutants (for example at a larger `depth`), pass `mutation_ids=[...]` with the same `num_mutations` and `seed`.
- A harness with no active assertions returns `NO_ACTIVE_ASSERTIONS`; a tautological assertion shows up as a 0% detection rate.

### Properties proved with a certificate

A `PROVED` from `fv_verify_certificate` was made to pass by whoever wrote the invariant, so check both directions on a temporary copy of the design with one bug that the property is about (a pointer step, a counter increment):

1. The unmodified tools find the bug: `fv_run_sby(mode="bmc")` on the copy fails on that property.
2. The same certificate is rejected on the copy: `fv_verify_certificate` returns `NOT_PROVED` or `DISPROVED`, never `PROVED`.

If the certificate still passes on the copy, it does not depend on the logic you changed: the proof is not about what you think it is about. Record the mutation and both results in the report.

Also check two things that strengthen confidence in a certificate proof:

- **Antecedent non-vacuity.** `reset window feasibility` checks that the reset prefix is satisfiable, not that every implication's trigger condition (`A` in `A |-> B`) is reachable under the invariant. Confirm each target property's antecedent is covered (`mode="cover"`) or satisfiable with the invariant. Check distinct pipeline-stage antecedents separately rather than conjoining them in one cycle (for example, an internal hit flag and its 1-cycle-registered output strobe may be mutually exclusive in the same cycle).
- **Independent second solver (for high-criticality properties).** When a pure bit-vector certificate closes with `solver="bitwuzla"`, re-run the exact same `certificate_file` with `solver="z3"` to rule out a single-solver defect.

## 2. Semantic Bridging (does the proof say anything about the hardware?)

A proof holds for Yosys's reading of the RTL. Record which of these closed the gap (details in `sec_and_bridging.md` §2):

- **Option A** — RTL proved equivalent to the Synplify `.vm` netlist with `fv_run_sec_netlist`.
- **Option B** — the Yosys netlist from `fv_export_yosys_netlist` passes the existing simulation testbench.
- **Neither** — say so explicitly: "No hardware bridge; pre-synthesis check only."

## 3. Report (`fv_generate_report`)

```
fv_generate_report(module_name=..., run_ids=[...], property_sources={...}, frontend=..., proof_type=...,
                   bridging_status=..., parameters_used={...}, production_extrapolation="...", assumptions=[...])
```

- **`run_ids`**: `verified_from_registry` binds the results to records, not to a complete specification. Manual cover and mutation summaries are ignored for bound reports. Without IDs the summary is manual and unverified.
- **Include relevant failures and timeouts.** `omitted_run_ids` lists other known runs with the same hashed inputs; check whether different settings explain them. It cannot find records never loaded, dependencies not listed as inputs, or missing requirements.
- **Configuration matters.** A cover in a reduced model does not witness the production proof. Review missing-cover warnings, especially across changes to parameters, defines, cutpoints, probe bindings or `.sby` tasks. A passed cover witnesses only the named scenario, not every property. Report missed covers separately from proven unreachability.
- **Input drift & mid-run edits.** Each run hashes its inputs before execution starts and re-checks them at completion. If a file changed **while a run was executing**, the run is marked `inputs_modified_during_run=True` (`invalid_runs`) and cannot be used as sign-off evidence — re-run on stable files. If a file changed **between listed runs**, `input_drift` names which runs saw which version. When a single source file holds multiple independent modules and an edit only touched another module, verify via diff that the target module and all shared macros/parameters/submodules were untouched, and state explicitly in the report which modules were not re-run; if the target module or any shared dependency changed, re-run the full proof chain (cover + proof + mutation).
- **Persistence & limits of the binding.** By default records live in memory only (zero local disk writes); set `FPV_REGISTRY_PATH` for an append-only JSONL registry across restarts, or pass previously exported `evidence_manifest.json` files to `fv_generate_report(..., prior_manifests=[...])`. The report is still editable Markdown and not tamper-evident: to re-check independently, re-run on the hashed inputs.
- **`property_sources`** (`{"a_no_overflow": "spec:FIFO-REQ-01", "h_cnt_bound": "impl"}`) separates requirements from helper invariants. Missing entries on property rows trigger a report warning (`unspecified_properties`). It is your own labelling: it makes the split visible, it does not prove a property came from the specification. When a written specification exists, write the `spec:` properties from it before reading the RTL internals.
- **`production_extrapolation`**: for every scaled parameter, cutpoint and stand-in model, state why the result carries over to the production configuration and what does not carry over (for example the exact latency of a counter that was shortened).
- **`assumptions`**: every `assume` in the harness, each with the environment guarantee that justifies it.
- **`evidence_dir`**: pass it only when the user wants the run records and traces archived on disk. Leave `cleanup_temp_traces=False` while reports are being generated.

## Reading results correctly in a report

- `expect fail` tasks (reachability checks) end with `status="FAIL"` when they succeed; the report shows them as `FAIL (expected: fail)`. `PASS (UNEXPECTED: ...)` means the scenario was **not** reached.
- `TIMEOUT`, `UNKNOWN`, `UNDECIDED`, `CANCELLED`, and `NOT_PROVED` / `ERROR` are not passes. Report disproved, undecided and unselected properties separately. `all_selected_proved` can be true when `all_proved` is false: check `checked_properties` against `total_properties`. Reconcile the active assertion inventory with the requirements, including optimized-away checks.
- A per-property result marked "proved assertions as constraints" was proved using the assertions that the same run had already proved on their own. It is a full proof; the report shows it so the dependency is visible.
- A bounded `PASS` (BMC, or the deadlock stall counter) covers only the stated depth. Give the depth.
- An unlabelled assertion appears under a generated name with its `file:line`. Label assertions in new harnesses so reports read well: `a_no_overflow: assert (...)`.
