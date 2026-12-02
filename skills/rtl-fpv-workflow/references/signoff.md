# Sign-off Gates & Report

Run these three gates, in this order, before calling a block formally verified.

## 1. Mutation Sanity Gate (are the assertions able to fail?)

- **Targeted (required):** `fv_check_mutation(strategy="targeted", mutations=[{"name": "...", "file": "...", "find": "...", "replace": "...", "expected_assertion": "..."}], ...)` with deliberate bugs. Pass the same `probes` / `cutpoints` / `aux_files` / `params` the proof used. The un-mutated baseline must pass (enforced; `BASELINE_FAILED` otherwise). Confirm every mutant is `CAUGHT`.
  - Always give `expected_assertion`. Without it, *any* failing assertion counts as caught, which hides the case where the intended assertion is too weak and an unrelated one fires.
- **Random (for control-heavy or high-criticality blocks):** `fv_check_mutation(strategy="random", target_module=..., num_mutations=20, depth=...)`, then read `escaped_by_source`.
  - Set `depth` above the block's `max_cover_step`. The default of 20 is too shallow for a design that needs dozens of cycles to reach its interesting states: mutants in that logic escape simply because BMC never gets there.
  - Escapes clustered in a datapath that no assertion reads are a statement about property scope, not about the mutation run. Either add properties or record the datapath as out of scope.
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

- **`run_ids`**: the server fills the results table, input hashes, cover depth and mutation summary from its own records of those runs, so you cannot mistype a verdict. Without `run_ids` the report is marked as an unverified manual summary.
- **List every run made on the same inputs, including the failed and timed-out ones.** The tool shows only what you list.
- **Input drift.** If a file changed between the listed runs, the report carries a warning and the tool returns `warnings` / `input_drift` naming which runs saw which version. A cover or mutation run made before the last harness edit says nothing about the edited harness: re-run it on the final inputs. Files are compared by path, so a renamed copy is not detected.
- **What the binding is worth.** The records live in the current server process and vanish when it restarts; the report is editable Markdown. It keeps an honest report consistent with what the tools returned. It is not tamper-evident, and the report cannot be re-checked later except by re-running the tools on the hashed inputs. Say this if asked how far the report can be trusted.
- **`property_sources`** (`{"a_no_overflow": "spec:FIFO-REQ-01", "h_cnt_bound": "impl"}`) separates requirements from helper invariants. It is your own labelling: it makes the split visible, it does not prove a property came from the specification. When a written specification exists, write the `spec:` properties from it before reading the RTL internals.
- **`production_extrapolation`**: for every scaled parameter, cutpoint and stand-in model, state why the result carries over to the production configuration and what does not carry over (for example the exact latency of a counter that was shortened).
- **`assumptions`**: every `assume` in the harness, each with the environment guarantee that justifies it.
- **`evidence_dir`**: pass it only when the user wants the run records and traces archived on disk. Leave `cleanup_temp_traces=False` while reports are being generated.

## Reading results correctly in a report

- `expect fail` tasks (reachability checks) end with `status="FAIL"` when they succeed; the report shows them as `FAIL (expected: fail)`. `PASS (UNEXPECTED: ...)` means the scenario was **not** reached.
- `TIMEOUT`, `UNKNOWN`, `UNDECIDED`, `CANCELLED`, and `NOT_PROVED` / `ERROR` from a certificate check are not passes. A per-property run with `all_proved=False` is a partial result: list which properties remain open.
- A per-property result marked "proved assertions as constraints" was proved using the assertions that the same run had already proved on their own. It is a full proof; the report shows it so the dependency is visible.
- A bounded `PASS` (BMC, or the deadlock stall counter) covers only the stated depth. Give the depth.
- An unlabelled assertion appears under a generated name with its `file:line`. Label assertions in new harnesses so reports read well: `a_no_overflow: assert (...)`.
