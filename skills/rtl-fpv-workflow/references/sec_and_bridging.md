# Sequential Equivalence Checking (SEC) & Semantic Bridging

## 1. The Semantic Divergence Trap (Yosys vs Synplify vs Questa)

A passing Yosys/SBY formal proof proves your properties on **Yosys's interpretation of the RTL**, NOT automatically on the FPGA bitstream synthesized by Synplify or simulated by QuestaSim.

Real failure modes observed in production:
- **Yosys `read_verilog -sv` quirks**: Complex SystemVerilog 2012 constructs (interfaces, structs, `always_comb` loop indexing, signed/unsigned width inference) can be silently mis-elaborated by Yosys's native Verilog frontend.
  - **Mitigation**: Use `frontend="slang"` (the default `"auto"` in `fpv-mcp` automatically picks `slang` when `slang.so` is present!).
- **Synthesis vs Formal divergence**: Vendor synthesis tools (for example Synplify Pro) may optimize away X-handling, infer latches differently, or interpret vendor attributes/pragmas differently from Yosys.

## 2. Bridging Options & Minimum Baseline (Record in Sign-off)

Record which option closed the semantic gap in `fv_generate_report(bridging_status=...)`:

| Option | Method | What It Establishes | Tool Call |
|---|---|---|---|
| **Option A — Post-Synthesis SEC (Hardware Bridge)** | Prove RTL equivalent to the actual Synplify `.vm` gate-level netlist | Closes RTL -> Synplify synthesis semantic gap mathematically | `fv_run_sec_netlist(...)` |
| **Option B — Yosys Netlist Co-Simulation (Sim Bridge)** | Export Yosys's elaborated Verilog netlist and run existing QuestaSim/Verilator testbench on it | Verifies Yosys interpretation matches simulation golden | `fv_export_yosys_netlist(...)` |
| **Minimum Pre-Synthesis Check (Not a Bridge)** | Elaborate via `slang` (IEEE 1800-2017 frontend), resolve `fv_analyze_design` warnings, pass mutation checks | Sanity floor only when `.vm`/sim bridge is unavailable; does NOT link Yosys to Synplify or Questa | `fv_analyze_design` + `fv_check_mutation` |

*Note on EBMC*: If exporting a Yosys netlist for EBMC 6.1, pass `splitnets=True` to `fv_export_yosys_netlist` to work around EBMC's bit-wise vector assignment bug.

## 3. RTL-vs-RTL SEC (`fv_run_sec_rtl`)

- **Zero-latency refactoring & state re-encoding** (`method="auto"`, default):
  - Directly runs `auto_dprove` (reset/warmup-aware miter + ABC `fold; dprove`/`pdr`), which does not depend on matching internal signal names, proves strong reachability-based sequential equivalence from reset/initial state, and emits a CEX VCD on mismatch. Pass `method="equiv"` explicitly only if you specifically want Yosys structural `equiv_make` -> `equiv_simple` -> `equiv_induct` (`equivalence_semantics="inductive_structural_equiv"`).
  - **Multi-clock & multi-reset**: Automatically detects clocks (`clk`, `wclk`, `rclk`, `clk_i`, `pclk`, etc.) and resets (`rst_n`, `wrst`, `rst_ni`, etc.), reporting `clocks_detected`, `resets_detected`, `actual_miter_mode`, `multi_clock_unified`, and `warnings` explicitly in the return JSON. Note that `auto_dprove` ties multiple clocks synchronously onto one miter clock (asynchronous CDC phase timing is NOT modeled). If auto-detection misses a non-standard port name, it reports `actual_miter_mode="unconstrained_zero_init"` with a warning—pass `clock_signals=[...]` / `reset_signals=[...]` explicitly.
  - **Valid-qualified outputs**: Pass `valid_qualified_outputs={"out_valid": ["out_d", "out_c"]}` when un-reset datapath outputs are only meaningful when their qualifier is high (`out_valid` itself is still compared unconditionally every cycle after reset/warmup).
  - Use `reset_cycles` (default `1`) and `warmup_cycles` (default `0`) when un-reset pipeline flops require `N` cycles to flush before comparing outputs.
  - Use `ignore_ports=["dbg_*"]` if debug/instrumentation ports intentionally differ.
- **Pipeline / latency-shifted refactoring** (e.g., adding a register stage, retiming):
  - Write a small miter module instantiating `<top>_gold` and `<top>` (or `gold_<suffix>` / `gate_<suffix>`, or override explicitly via `gold_module_name` / `gate_module_name`) with identical inputs, delaying the faster output by `N` cycles after reset, and asserting output equality (`assert(gold_out_d == gate_out)`).
  - Run `fv_run_sec_rtl(..., method="miter_dprove", miter_file="miter.sv", miter_top="sec_miter")`. Gold and gate are elaborated in separate Yosys runs so shared submodule names never collide, and ABC runs `fold; scleanup; dprove` so `assume` constraints are respected.
  - Always verify your SEC miter catches a real bug by mutating 1 bit in the gate RTL (`fv_check_mutation`)!
- **Automatic CEX VCD on `NOT_EQUIVALENT`**:
  - When `keep_traces=True` (default) and `auto_dprove` or `miter_dprove` returns `NOT_EQUIVALENT`, `fpv-mcp` automatically runs a fast SMT-BMC trace extraction (`yosys-smtbmc -s bitwuzla --dump-vcd`, falling back to `boolector` if unavailable) and returns `trace_files` + `cex_frame` so you can immediately call `fv_inspect_cex(vcd_path=...)` to see which cycle and output diverged.

## 4. RTL-vs-Synplify `.vm` Netlist SEC (`fv_run_sec_netlist`)

`fv_run_sec_netlist` automates all four steps (defaults to `method="auto"`):
0. **Optional Automatic Synthesis (One-Step Hardware Bridge)**:
   - When Synplify Pro is installed locally (`fv_env_check()["synplify"]["available"] == True`), you can **omit `synplify_vm_file`**: `fv_run_sec_netlist` automatically synthesizes `rtl_files` in an isolated temp workspace (`disable_io_insertion=True`), runs SEC against the resulting `.vm`, and returns `synplify_summary` (device, warnings, latches, resource usage, `generated_prj`).
   - You can also call `fv_run_synplify(files=[...], top=..., mode="compile")` or `fv_analyze_design(..., run_synplify_check=True)` directly to run fast Synplify Pro compile/latch cross-checks without full mapping.
1. **Primitive Coverage Audit (Fail-Fast)**:
   - Scans every cell instantiated in the `.vm` file (including IEEE 1364 escaped identifiers `\\escaped `) and compares against the built-in primitive models, when this edition includes them (`fv_list_models`), plus any `extra_prim_files`. Without built-in models every primitive must come from `extra_prim_files`.
   - **Gate-only models vs shared boundary stubs**: Pass `extra_prim_files` for gate-only primitive models (loaded with `-overwrite` on the gate side only), or pass `shared_stub_files` when replacing a complex hard macro / IP boundary on **BOTH** gold RTL and gate `.vm` simultaneously.
   - **Fail-Closed Hard-Macro Policy**: Complex hard macros (`DP32K`, `PDPSC32K`, `MULT18X18A`, `MPPHYX4A`, `MPPCIEX8A`, `PLL`, `OSCA`, `PCLKDIV`, `JTAG*`, `RVL_*`, etc.) are intentionally **NOT** approximated with unverified generic models. When detected, `fv_run_sec_netlist` fails fast with `MISSING_PRIMITIVES` + `missing_hard_macros` + `recommendation` (align both sides at the IP boundary via `shared_stub_files`, or supply a gate-only parameter-pinned model differentially verified against the vendor's simulation library via `extra_prim_files`).
2. **Synplify Attribute Preprocessing (`prep_synplify_vm`)**:
   - Converts Synplify's string parameters `.INIT* ="0x..."` (arbitrary hex width -> `4*N'h...`, including 80-hex-digit EBR `INITVAL_xx`) and `.INJECT0="YES"/"NO"` -> `1`/`0`.
3. **Equivalence Proof**:
   - Parses gold RTL with `frontend`, `params`, `defines`, and `include_dirs`, while ALWAYS parsing the already-synthesized `.vm` netlist + primitives with Yosys native Verilog (avoiding `read_slang` crashes on escaped `.vm` instance names and never applying RTL `params` to the `.vm`).
   - Supports `method="auto"` (default), `"equiv"`, `"auto_dprove"`, or `"miter_dprove"`, plus `clock_signals`, `reset_signals`, `reset_cycles`, `warmup_cycles`, `valid_qualified_outputs`, `gold_module_name`/`gate_module_name`, and automatic CEX VCD dumping (`keep_traces=True`).
