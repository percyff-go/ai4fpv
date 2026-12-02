# Proving a Hard Property with a Certificate

`fv_verify_certificate` checks an inductive invariant that **you** propose for one assertion. The solver does not search for the proof; it checks yours, which takes seconds where the search timed out. Nothing you write is trusted: the property is `PROVED` only when every obligation below is refuted by the solver.

## When to use it

Only after these have failed on the property, in this order:

1. `fv_prove_per_property`, also with `reuse_proved=True`.
2. Helper invariants written as `h_*` assertions in the harness (`solver_escalation.md` §5), proved by `fv_prove_per_property` or `fv_run_sby(mode="prove")`.

A certificate is the next step when the invariant is known but the engines cannot close it: the induction step is one large query that times out, or the invariant needs integer arithmetic or a sum over memory words that is awkward in SystemVerilog. It costs more to write than `h_*` assertions and is harder for a colleague to read, so do not start with it.

## What you write

A text file of SMT-LIB `define-fun` commands over the Yosys model of the harness. Any other command is refused.

```smt2
; a and b move together and stay in range
(define-fun inv ((s |cnt9_s|)) Bool
  (and (= (|cnt9_n a| s) (|cnt9_n b| s))
       (bvule (|cnt9_n a| s) #x8)))
; optional: a fact about three consecutive states x -> y -> z
(define-fun lem_rng ((x |cnt9_s|) (y |cnt9_s|) (z |cnt9_s|)) Bool
  (bvule (|cnt9_n a| y) #x8))
```

```
fv_verify_certificate(files=[...], top="cnt9", property="a_goal",
                      certificate_file="cert.smt2", invariant="inv", step_lemmas=["lem_rng"])
```

Names in the model (`<top>` is the harness module; the design is flattened, so paths look like `dut.u_q.wr_ptr`):

```smt2
|<top>_s|                                ; the state sort
(|<top>_n <path>| s)                     ; a signal in state s: Bool if 1 bit wide, (_ BitVec N) otherwise
(select (|<top>_m <path>| s) <address>)  ; a memory word
(ite (|<top>_n <path>| s) #b1 #b0)       ; a 1-bit signal as a bit-vector
```

Do not guess a name. Pass `model_out="model.smt2"` once and search that file: every usable signal has a line `; yosys-smt2-wire <path> <width>`, every memory `; yosys-smt2-memory <path> ...`, every assertion `; yosys-smt2-assert <index> <name>`. A signal that `opt` removed is not there: observe it through a `probes` entry, as in any other run.

Function names must be plain identifiers that neither SMT-LIB nor the model uses. Helper functions of any signature are allowed and keep the invariant readable; every function of one state is evaluated for you when an obligation fails.

`solver="z3"` handles integers (`bv2int`, `+`, `<=`), arrays and quantifiers. `solver="bitwuzla"` is faster on pure bit-vector and array (`QF_AUFBV`) certificates and rejects anything else. When an invariant can be written without `Int` or `forall` (using `bvadd`, `bvsub`, `bvurem`, `extract` and finite unrolling), start with `solver="bitwuzla"` — on designs with multiple array memories it is typically 3–4x faster than `z3` — and keep `z3` as an independent second-solver cross-check.

Two SMT-LIB pitfalls when generating a certificate by script:
- `bitwuzla` rejects unary `(and x)` / `(or x)` and empty `(and)`: emit `x` directly for a single conjunct and `true` for an empty list.
- If a synchronous memory read register was absorbed into the memory read port during elaboration, verify its name in `model_out` first, and either observe it via `probes` or express the relation directly through `(select (|<top>_m <mem>| s) <addr>)`.

## Structural Patterns for 1-Inductive Certificates

Most hard hardware proofs that stall IC3/k-induction reduce to a compact, quantifier-free 1-inductive invariant (often needing zero `step_lemmas`) built from a small set of recurring RTL structures:

- **FSM stage as implicit history depth.** Before adding auxiliary history counters to the harness, check whether the FSM's own staging (`IDLE` → `WARMUP(0..k)` → `ACTIVE`) already encodes that a precondition has held for at least `H` consecutive cycles, and express the invariant piecewise by stage.
- **Bounded write-pointer window on memories (no `forall`).** When reads trail a write pointer by a bounded offset `d ∈ [d_min, d_max]` (FIFOs, sliding/reorder buffers), unroll `j = 1..H` over `(select (|<top>_m mem| s) (bvsub wp #b...))` for only the control/tag bits needed by the property. That stays in `QF_AUFBV` and keeps `bitwuzla` fast.
- **Registered read-pipeline propagation.** For multi-stage synchronous memory reads (`rd_addr` → `r1` → `r2`), gate each stage by its pipeline-valid/prime counter and link each stage's tag bit to the phase expected `1`, `2`, … cycles after the read address was issued.
- **One-cycle fault / drop-out boundary.** When an upstream sub-block can drop a ready/lock condition one cycle before the downstream FSM exits its active state, requiring "active ⇒ upstream valid" breaks consecution on that cycle. Allow the 1-cycle overlap explicitly and bound any in-flight flags or counters using the fault's trigger condition.
- **Twin-register equivalence.** When two registers share the exact same next-state logic across all branches, assert `(= reg_a reg_b)` in the invariant to prune unreachable combinations.

## What is checked, and what a failure means

| Obligation (in this order) | Claim | If it fails |
|---|---|---|
| `reset safety k`, k = 0..`warmup` | the property holds k steps after reset | `DISPROVED`: a reachable violation. Stop writing lemmas; reproduce with `fv_run_sby(mode="bmc", depth=k+1)` and triage it as a `bmc_cex`. |
| `invariant initiation` | the invariant holds `warmup` steps after reset | The invariant is wrong for the reset state, or reset takes longer than `warmup` steps. `state_values` is that reachable state. |
| `target in next frame` | invariant in x, x → y ⇒ property in y | If x is unreachable, the invariant is too weak: add what is unreachable about x. If nothing about x is unreachable, the property is false: run BMC deeper than `warmup`. |
| each step lemma | invariant in x, x → y → z, earlier lemmas ⇒ this lemma | The lemma is false as written, or needs a conjunct of the invariant that is missing. |
| `invariant consecution` | invariant in x, x → y → z, all lemmas ⇒ invariant in y | Not inductive. Compare x and y: usually a guard is missing (control state, valid bit, mask bit). |

On `NOT_PROVED`, `state_values` holds, for x / y / z, the registers that differ between them, your one-state functions and the `signals` you named; `registers_equal_in_all_states` holds the rest. Read the values before changing anything, and change the one conjunct they point to.

`UNKNOWN` is a solver timeout or `unknown`: split the failing step into smaller step lemmas (a balance equation per counter, one lemma per queue slot), or drop quantifiers. `ERROR` is a solver error (a typo, a sort mismatch): nothing was established.

## Working rules

- **Say the argument in words first.** One sentence per conjunct: why can the design never leave it? A conjunct you cannot explain is a guess, and the counter-model will send you in circles.
- **Aim for 1-inductive first; add step lemmas only when consecution stalls.** A self-contained 1-inductive invariant with `step_lemmas=[]` is simpler to maintain and often closes directly in `bitwuzla`. Step lemmas are for the solver, not for the proof: add them only when a single consecution query times out or returns `unknown` ("occupancy in y = occupancy in x + push − pop", "slot j in y is slot j or j+1 of x"), ordered so each can use the ones before it.
- **Stop when it stops moving.** If two rounds in a row fail at the same obligation and the counter-model shows the same kind of state, stop. Report the invariant so far, the failing obligation and the state values. Do not keep adding conjuncts to make one counter-model go away.
- **`warmup`** is the number of transitions after reset before the invariant must hold (default 2: the reset step and one more). Raise it only when reset really takes longer; every step of it is checked without the invariant.
- **Never** weaken the harness to get a pass: no added `assume`, no removed assertion.

## After `PROVED`

A certificate proof is as strong as any other unbounded proof of the same model, but it was made to pass by the same person who wrote it. Before reporting it, run the two-sided check in `signoff.md` ("Properties proved with a certificate"), and list the run in `fv_generate_report`: the certificate file is hashed with the other inputs. The usual limits apply: scaled parameters, cutpoints and stand-in models need their extrapolation argument.
