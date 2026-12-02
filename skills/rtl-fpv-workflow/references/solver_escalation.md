# Solver Escalation Ladder & Performance Tuning

Distilled from OSS CAD Suite formal runs on production FPGA designs (Ethernet PCS / FEC, multi-channel DMA, bus bridges).

## 1. Engine Selection Matrix

| Stage | Recommended Tool / Engine | Best For | Known Pitfalls |
|---|---|---|---|
| **Non-vacuity (`cover`)** | `fv_run_sby(mode="cover", engine="smtbmc bitwuzla")` (default; auto-falls back to `boolector`) | Reaching deep states quickly, validating assumes | If `cover` returns `UNREACHED`, stop—`bmc` PASS is vacuous! |
| **Fast BMC (<= 40 cycles)** | `fv_run_sby(mode="bmc", engine="smtbmc bitwuzla")` | Bit-vector & array heavy RTL (FIFOs, DMA, AXI) | Slower than `abc bmc3` at depth > 60 on pure control logic |
| **Arithmetic / GF / Counter BMC** | `fv_run_sby(mode="bmc", engine="smtbmc yices")` | Wide adders, comparators, address math | Less strong on large unflattened arrays than Bitwuzla |
| **Deep Bit-level BMC (> 50 cycles)** | `fv_run_sby(mode="bmc", engine="abc bmc3")` | Long pipelines, LFSR/scramblers, multi-frame protocols | Requires bit-blasting; huge memories will blow up AIGER. **Use it to answer "does a failure exist and at which frame", not to get a waveform**: SBY's AIGER-witness conversion can crash after ABC finds the counterexample. `fv_run_sby` then still returns `FAIL` with `cex_step` and a warning, but no VCD and no assertion name — re-run `smtbmc` at `depth = cex_step + 2` (optionally with `skip`) for the trace. |
| **Unbounded Proof (DEFAULT)** | **`fv_prove_per_property`** (`cone -O k -R 1; scleanup; pdr`) | Multi-property harnesses (control + status + datapath) | **Must try first** before monolithic `abc pdr`! |
| **Unbounded (Inductive / Datapath)** | `fv_run_sby(mode="prove", engine="smtbmc bitwuzla")` | Designs with natural k-induction depth (`k <= 15`) or wide words | Fails at step 0 without helper invariants on unreachable states |
| **Unbounded (Hard Bit-level IC3)** | `fv_prove_per_property` (built-in `fallback_engines=["abc dprove", "pono ic3bits"]`; add `"rIC3"` where it is installed) or `fv_run_sby(..., engine="btor pono")` | Single hard property where ABC PDR stalls | Note: `avy.exe` is unstable on Windows (`0xC0000005`); prefer `pono ic3bits` / `pono ic3ia` locally and reserve `avy` for Linux `testhost` |
| **Liveness (`s_eventually`)** | `fv_run_sby(mode="live", engine="smtbmc bitwuzla")` or `aiger suprove` | Arbiter starvation-freedom, drain completion | Requires explicit fairness `assume`s on backpressure |

## 2. Why Per-Property ABC PDR + Fallback (`fv_prove_per_property`) Wins

In real designs (for example the Chien search, key-equation solver and alignment-marker lock of a Reed-Solomon FEC), monolithic `sby` with `abc pdr` puts ALL assertions into a single AIGER miter:
- One complex datapath assertion causes PDR to spend hours refining frames, blocking 15 trivial control assertions in the same harness.
- Worse, running N separate `sby` processes re-runs Yosys elaboration N times and risks OOM.

`fv_prove_per_property` solves both:
1. Elaborates **once** with Yosys -> writes folded AIGER + `.ywa` witness map (plus BTOR + `.ywa` when any `pono` fallback is configured).
2. Spawns bounded parallel `yosys-abc` workers (each `< 200 MB` RAM), running:
   ```
   read_aiger design.aig; fold; cone -O <idx> -R 1; scleanup; pdr -T <timeout>
   ```
   `cone -O <idx> -R 1` slices the exact Cone of Influence (COI) for property `<idx>` alone (keeping all folded constraints), often shrinking latches by 5x–20x!
3. If an individual property still returns `UNDECIDED` or `TIMEOUT`, automatically escalates **only that single property** through `fallback_engines` (default `["abc dprove", "pono ic3bits"]`; also supports `"pono ic3ia"`, `"pono ind"`, `"pono mbic3"`). Pass `fallback_engines=[]` to skip fallback.
4. **rIC3** (`fallback_engines=["rIC3", "abc dprove", "pono ic3bits"]`) is a newer IC3 implementation than ABC's and runs on the same single-property cone, right after PDR and before the other fallback engines. Linux builds of the OSS CAD Suite include it; the Windows build does not, and the tool then skips it with a warning. `fv_env_check` shows whether it is there. Installed locally, it is part of the default engine list and needs no parameter. `target="testhost"` runs it on the SSH host instead: only when the user asked for the remote host (rule 8). What to expect: on the control-heavy harnesses measured so far it decided the same properties as PDR, some of them several times faster; a property that PDR cannot close because an invariant is missing stayed open under rIC3 too. It is a faster search, not a substitute for helper invariants.
5. With `reuse_proved=True`, what is still open is retried with the assertions already proved in this call as constraints (up to 3 rounds while a round proves something new). Only unbounded proofs are reused, and only in a later round, so nothing is assumed before it is proved. A result obtained this way has `reuse_round`; `reuse_of_proved.rounds` lists what was assumed. It is off by default: each round can cost one more timeout per open property, and on harnesses without helper invariants it has proved nothing new in the runs made so far. Switch it on once the harness has `h_*` helpers (§5). What to expect there: on a harness with about 1400 assertions, most of them helpers, 116 were proved alone and three rounds added 14 more (11, 2, 1), all of them helpers, at about 40 minutes per round with 16 workers and 30 s per property. The helpers of that harness are mostly inductive only together, which this mode cannot use. So with many helpers run `fv_run_sby(mode="prove")` first, and use this mode to find out which assertions stay open when the joint induction does not converge, with a short `per_property_timeout_sec`.

## 3. Handling State Explosion (COI FF Leaderboard)

Reading `total_ff_bits` / `top_ff_contributors` from `fv_analyze_design` (rough guides from past runs, not limits):

| State in the cone | What usually works |
|---|---|
| under ~200 FF bits | Direct unbounded proof (`fv_prove_per_property`, or `smtbmc` k-induction) |
| ~200 to ~1500 FF bits | Scale parameters (FIFO depth 4 or 8, shorter counters) or cutpoint datapaths; record the extrapolation argument |
| over ~1500 FF bits | Split into submodule harnesses with assume-guarantee contracts, or separate control logic from large RAMs and pipelines |

Always pass `params` matching the real harness instantiation to `fv_analyze_design`; a bypass or stub default left active makes the cone look smaller than it is.

When the counts are large:
1. **Replace vendor FIFO/RAM with formal models** (built-in ones are listed by `fv_list_models`; otherwise write one):
   - Exact data-path proof: a small behavioural model with scaled depth (`DEPTH=4` or `8`).
   - Control-plane proof: an abstract model (only an occupancy counter plus `anyseq` data), which removes the memory array completely.
2. **Cutpoint irrelevant upstream/downstream state**:
   - Pass `cutpoints=["u_dut.u_crc.crc_reg"]` to `fv_run_sby` or `fv_prove_per_property` to free-variable that node instead of carrying its entire COI.
3. **Parameter Scaling + Extrapolation Rule**:
   - Scale counters/depths/channels to minimum structurally complete values (e.g., `DEPTH=4` to test empty, partial, full, wrap-around; `CHANNELS=2` or `3` for arbitration fairness).
   - **Always document** in `fv_generate_report`: *why* the scaled parameter preserves all corner cases (wrap bit, pointer MSB equality, tie-breaking) and *what* cannot be extrapolated (e.g., exact cycle latency of a 1024-cycle watchdog timer).

## 4. Run-Time Budget for Deep BMC

SMT-based BMC cost generally grows faster than linearly with depth, so "just raise `depth`" stops working at some point; where that point lies depends on the design and has to be found by watching the per-step progress of a run. (One data point, not a rule: on a ~1000-FF control model with free inputs, a user saw each step beyond roughly 45 take about twice as long as the previous one.) Before launching a long run:

1. **Shrink the thresholds, not the depth.** If the scenario needs a counter to reach N (watchdog, timeout, retry limit, stall detector), make N a harness/DUT parameter and scale it down (`params={...}`) so the scenario needs fewer steps. Record the scaling in the extrapolation argument.
2. **Use a deterministic warm-up prefix.** Constrain the first K steps to one fixed legal sequence (reset, configuration writes, link bring-up) with `assume`s gated on a step counter, so the solver only searches the steps that matter. (Same single data point: this changed one search from no result in 30 minutes to a counterexample in 11.) Re-run `cover` afterwards: the prefix must not make later scenarios unreachable.
3. **Skip assertion checks during the prefix** with `fv_run_sby(..., skip=K)` (bmc/cover only) when no failure is possible before step K.
4. **Traces are fast by default; use `keep_traces=False` when you do not need waveforms.** For single-clock declarative `smtbmc` runs, `fv_run_sby` runs with `vcd off` (writing only lightweight `.yw` witnesses) and replays `.vcd` via `yosys sim` so wide designs no longer stall in SMT VCD dumping. Pass `keep_traces=False` to skip VCD replay altogether.
5. **Anything expected to exceed ~20 minutes goes in the background** (works for both `target="local"` and `target="testhost"`): `fv_run_sby(..., background=True)` returns a `job_id`; poll with `fv_job_status(job_id, wait_sec=600)` (reports the step reached so far) and stop with `fv_job_cancel(job_id)`. A blocking call that stays silent for about 30 minutes is aborted by the MCP client and its result is lost.
6. **Do not rely on several blocking calls in one message overlapping.** The server runs simultaneous calls in parallel, but the client may send them one at a time, so a long call delays every call queued behind it. Background jobs overlap regardless (up to `max_local_workers`); long SMT runs compete for memory and cores, so prefer one long job at a time plus short ones.

## 5. K-Induction Triage Cheat Sheet

When `smtbmc` `prove` fails in the induction step (`trace_induct.vcd`):
1. Run `fv_inspect_cex(".../trace_induct.vcd", signals=[...])` naming the state registers in the failing property's cone. `only_changing_signals=True` leaves every signal that keeps one value for the whole trace out of the table and out of `step_0_state`; on an induction trace they come back in `step_0_constant_signals`. Read them: an FSM parked in an unused encoding never changes, and it is what you are looking for.
2. Inspect step 0: k-induction starts from an **arbitrary** register state that satisfies the assumptions and assertions, NOT from reset. Say in one sentence why that state cannot be reached from reset. The helper invariant you then add is the check of that sentence: if it fails from reset, the state is reachable and the original failure is real, just deeper than the earlier BMC depth.
3. Add helper invariants in dependency order. Step 0 of an unconstrained design is wrong in several ways at once, and the local ones hide the rest:
   1. **Local legality** (depends on nothing else): legal FSM encodings (`state inside {IDLE, REQ, WAIT, DONE}`), one-hot, counter and pointer ranges.
   2. **Relations between registers**: `count == (wr_ptr - rd_ptr)`, `full == (count == DEPTH)`, `empty == (count == 0)`, mutual exclusion of flags, a stage's `valid` implying what the previous stage recorded.
   3. **The property you wanted in the first place.**

   Re-run after each level and read the new trace instead of guessing the next level.
4. Add every invariant as an **`assert`** (never `assume`!), so it is proved from reset AND inductively. In `mode="prove"` all assertions of the harness form one joint induction hypothesis, so invariants that only hold together are proved together there. `fv_prove_per_property(..., reuse_proved=True)` proves each assertion alone first and then retries the open ones with the proved ones as constraints: an invariant that rests on others which are provable alone gets through, a group that is only inductive together does not.
5. Before a re-run that takes long, check the new invariant against the trace you already have: it must be false at step 0. If it is true there, it does not exclude this counterexample.
6. Stop when it stops moving. If two rounds in a row fail on the same property with the same kind of step-0 state, do not add a third invariant against that one trace: report the invariants proved so far, the open property and the trace.

A property that only times out (no trace at all) gives you nothing to triage. Run it under `mode="prove"` with a small depth to get an induction trace, then proceed as above.

Shapes of level-2 invariants worth recognising. The queue one closed a real proof; the others come from analysing properties that are still open, so treat them as starting points:
- **Phase of a period that is not a power of two.** A counter that wraps at 10 and a pipeline flag that marks one phase: `flag_at_stage_k |-> cnt == (k + c) % 10`, usually only while the control state is `LOCKED`.
- **Queue workload.** Occupancy alone is not inductive when entries take several cycles to serve: bound occupancy plus the work still owed by the entries against the cycles left before the next arrival.
- **A bound that holds only for marked entries.** `seen[k] |-> d[k] <= dmax`: without the `seen[k]` guard the invariant is false at reset.
- **Registers without a reset.** They are arbitrary in step 0 of every induction trace; state their value relative to a registered reset flag, or reset them in the harness model.

When the invariant is known and written down but the proof still times out, check it directly: `references/certificate.md`.
