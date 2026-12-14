# AI4FPV (`v1.1.0`) — Evidence-driven RTL Formal Verification

**AI4FPV** lets an AI coding agent (Claude Code, GitHub Copilot CLI, Cursor, or any MCP client) run RTL formal verification with the open-source **OSS CAD Suite** (`SymbiYosys`, `Yosys/Slang`, `ABC`, `Bitwuzla`, `Boolector`, `Yices`, `Z3`, `Pono`). It has two parts:

- an **MCP server** (`fpv-mcp`: 15 tools, 6 skill resources, 4 workflow prompts) that runs `sby` and friends in isolated work directories and returns structured results plus the exact script it executed;
- a **skill** (`rtl-fpv-workflow`) that helps the agent turn requirements into checks, choose a proof strategy, and distinguish a bounded result from an unbounded proof.

It is a transparent helper around mature upstream tools, not an automated sign-off platform.

Released under the MIT License, see `LICENSE`.

## Prerequisites

| Need | Notes |
|---|---|
| OS | Developed and verified on Windows 10/11; the MCP server (`fpv-mcp`) also runs on Linux (process-group cleanup uses POSIX `killpg`, remote offload uses SSH). |
| Python 3.10 or newer | Developed and tested with 3.12. |
| OSS CAD Suite | Download a release from <https://github.com/YosysHQ/oss-cad-suite-build/releases> and unpack it anywhere. Tested with the 2026-10-19 build. The suite must include the `slang` Yosys plugin for full SystemVerilog support (`fv_env_check` tells you). |
| Python packages `mcp>=2.1`, `anyio>=4.1`, `pydantic>=2` | Installed automatically by `pip` / `uvx` or `--install-editable`. |

## Install

### Option 1: Quick Install via `uvx` or `pip` (Recommended)

Run directly with [`uvx`](https://docs.astral.sh/uv/) (no manual clone needed):

```json
{
  "mcpServers": {
    "fpv-mcp": {
      "command": "uvx",
      "args": ["ai4fpv"]
    }
  }
}
```

Or install with `pip`:

```bash
pip install ai4fpv
# Launch the MCP server directly via `ai4fpv` (or `fpv-mcp`), or register MCP + local Skill:
python -m fpv_mcp.installer --target claude --verify
```

### Option 2: From a Local Clone / Release Archive

Unpack or clone this folder somewhere permanent (the agent's configuration will point at it), then from that folder:

```powershell
# Claude Code: installs dependencies, links the skill into ~/.claude/skills, registers fpv-mcp in ~/.claude.json, verifies
.\scripts\install_ai4fpv.cmd --target claude --install-editable --verify

# GitHub Copilot CLI
.\scripts\install_ai4fpv.cmd --target copilot --install-editable --verify

# One RTL project only (.github/skills and .mcp.json inside that project)
.\scripts\install_ai4fpv.cmd --target project --project-dir <your-rtl-project> --install-editable --verify
```

- **Where is the OSS CAD Suite?** It is found automatically if `yosys` is on `PATH`, or the suite sits under `D:\oss-cad`, `C:\oss-cad`, `C:\oss-cad-suite` or `%USERPROFILE%\oss-cad-suite`. Anywhere else, add `--oss-cad-dir <folder containing bin\yosys.exe>`.
- **Which Python?** The one that runs the installer is the one the MCP server will use. Use `--python <path>` to choose another.
- `--verify` starts the server the way the agent will, asks it for its tool list and its view of the toolchain, and exits non-zero with the reason if anything is missing. `--dry-run` shows what would change without touching anything. `--uninstall` removes the skill link and the MCP entry.
- Restart the agent (or reconnect its MCP servers) after installing.

PowerShell wrapper and direct call are equivalent:
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_ai4fpv.ps1 -Target claude -InstallEditable -Verify
python -m fpv_mcp.installer --target claude --install-editable --verify
```

The skill is installed as a link to this folder, so updating the folder updates the skill. Do not move or delete the folder after installing; re-run the installer if you do.

## First Use

Ask the agent, for example: *"Formally verify `examples/demo_fifo/sync_fifo.sv` with the harness `fv_sync_fifo.sv`. Check that the head is correct even while waiting for a read."* The FIFO is first-word fall-through: a check only on the pop cycle misses corruption during stalls. The example also contains a refactored FIFO for RTL-vs-RTL equivalence checking.

To check the installation yourself, without an agent:
```powershell
python -m unittest discover -s tests
```
About one minute; needs only the OSS CAD Suite.

## Tools (15)

| Tool | Purpose |
|---|---|
| `fv_env_check` | Is the toolchain usable (`ready`, `problems`), which tools and versions (including optional Synplify Pro) |
| `fv_list_models` | Built-in formal models and SEC primitive models included in this edition, if any |
| `fv_analyze_design` | Elaborate RTL: FF/memory sizes, assert/cover inventory, missing modules, semantic-hazard lint (optional `run_synplify_check=True` compile cross-check) |
| `fv_run_synplify` | Run Synplify Pro in an isolated workspace: `mode="compile"` for fast real synthesis lint/latch checks, or `mode="synthesize"` to generate a `.vm` netlist + resource usage |
| `fv_run_sby` | Isolated SBY run (existing `.sby`, or files + probes/cutpoints, `skip`, `extra_options`); `background=True` for long runs; reports `expectation_met` for `expect fail` tasks |
| `fv_job_status` | Poll a background job: step reached so far, or the final result (`wait_sec` to block) |
| `fv_job_cancel` | Cancel a background job and kill its process tree |
| `fv_prove_per_property` | One elaboration, then independent assertion cones (ABC PDR, fallback `abc dprove` / `pono`, and `rIC3` where installed or on the SSH host). For mutually inductive assertions try `fv_run_sby(mode="prove")` instead. |
| `fv_verify_certificate` | Check an inductive invariant you propose for one assertion (SMT-LIB `define-fun` only; z3 or bitwuzla); names the failed obligation and the state values of one failing case |
| `fv_inspect_cex` | Counterexample VCD as a Markdown table: one row per clock cycle, caller-ordered columns, step windows |
| `fv_run_sec_rtl` | RTL-vs-RTL sequential equivalence (multi-clock/reset, `valid_qualified_outputs`, counterexample VCD) |
| `fv_run_sec_netlist` | RTL-vs-Synplify `.vm` equivalence with primitive audit; omit `synplify_vm_file` to auto-synthesize via Synplify Pro in one step; refuses unmodelled hard macros |
| `fv_check_mutation` | Targeted or random mutation check: can the assertions fail at all? |
| `fv_export_yosys_netlist` | Yosys netlist for simulation bridging |
| `fv_generate_report` | Evidence report with warnings for partial selections, missing matching covers, omitted runs and changed inputs |

Every proving tool returns `generated_sby` / `generated_ys`, the script it ran, so results can be reproduced with plain `sby` / `yosys`.

## Reading evidence

- **Scope:** `fv_prove_per_property(property_indices=[...])` uses zero-based indices from this elaboration. Duplicates run once; empty or out-of-range selections are rejected. For subset callers, use `all_selected_proved` and `checked_properties` for the selection. `all_proved` now requires every active assertion in `total_properties`. No active assertions is not a proof.
- **Reachability:** an unreached cover may need a deeper search. BMC `PASS` covers only the checked prefix; a cover from another configuration does not establish reachability here. A failed induction step alone is not a reachable bug.
- **Mutation:** use `expected_assertion` with an exact label or hierarchical suffix, not a substring. Review `unverified_caught` and undecided mutants before trusting a detection rate.
- **Reports:** `verified_from_registry` means the server supplied the results, not that all requirements passed. With `run_ids`, manual cover and mutation summaries are ignored. Review `warnings` and `omitted_run_ids` for other known runs with the same hashed inputs, possibly under different settings. Declare all dependencies explicitly: file hashes do not discover transitive includes or the RTL behind a standalone `.sby`.

## MCP Resources & Prompts

Clients that do not load local skill directories can read the complete workflow and invoke guided prompts directly over MCP:

- **Resources (6):** `ai4fpv://skill/rtl-fpv-workflow` (`SKILL.md`) plus `ai4fpv://skill/references/{property-patterns,solver-escalation,sec-and-bridging,certificate,signoff}`.
- **Prompts (4):** `fpv_verify_rtl`, `fpv_triage_cex`, `fpv_run_sec`, `fpv_prove_with_certificate`.

## Known Limits

- **Netlist SEC needs behavioural models of the netlist's primitives.** Pass them with `extra_prim_files` unless this edition includes built-in ones (`fv_list_models` shows what is installed).
- **SEC ties all clocks to one miter clock.** Asynchronous phase relationships are not modelled, so SEC results say nothing about CDC.
- **`abc bmc3` witness recovery has one edge case.** `fv_run_sby` works around upstream `yosys-witness aiw2yw` unmapped-input crashes (via a `WITNESS` wrapper) and `aigsmt` signal-mismatch crashes (via verified `yosys sim` replay), so `abc bmc3` normally produces both a VCD and the failing assertion name. Only if a dropped unmapped internal free variable prevents replay from reproducing the failure will `fv_run_sby` discard the unverified VCD and return `FAIL` + `cex_step` + the `.ywa` assertion name (re-run `smtbmc` at `depth = cex_step + 2` for that waveform).
- **Assertions generated by a macro have no source location under the `slang` frontend** (`src` is null). `frontend="yosys_sv"` locates them.
- **Client cancel stops `fv_run_sby` and the two SEC tools only.** `fv_prove_per_property` and `fv_check_mutation` run to their own timeouts.
- **Background jobs are in memory; run records persist only when configured.** Set `FPV_REGISTRY_PATH` for an append-only JSONL run registry across restarts, or pass exported `evidence_manifest.json` files via `prior_manifests` to `fv_generate_report`.
- **The report is not tamper-evident.** It is filled in from the server's run records, which keeps an honest report consistent with what the tools returned; records vanish on restart, the Markdown can be edited, and only the runs the caller lists are shown.
- **A call that stays silent for about 30 minutes is aborted by the MCP client.** Use `background=True` for long runs.
- **Hard datapath proofs can exceed what the open-source engines converge on** (for example Reed-Solomon decoder properties); expect partial results and plan decomposition.

## Configuration (Environment Variables)

Set these in the `env` block of the `fpv-mcp` entry in the agent's MCP configuration (the installer writes `FPV_OSS_CAD_DIR` there when you pass `--oss-cad-dir`).

| Variable | Default | Purpose |
|---|---|---|
| `FPV_OSS_CAD_DIR` | Auto: `yosys` on `PATH`, then `D:\oss-cad`, `C:\oss-cad`, `C:\oss-cad-suite`, `%USERPROFILE%\oss-cad-suite` | OSS CAD Suite root. If set, it must be right: a wrong value is reported, not silently replaced. |
| `FPV_SYNPLIFY_BIN` | Auto from `PATH` (`synpwrap`/`synbatch`) | Optional Synplify Pro batch binary for `fv_run_synplify` and one-step `fv_run_sec_netlist` |
| `FPV_DEFAULT_TIMEOUT` | `600` | Default solver timeout in seconds |
| `FPV_MAX_WORKERS` | `max(1, min(4, cpu_count // 2))` | Parallel workers for per-property proofs and background jobs |
| `FPV_REGISTRY_PATH` | Unset (in-memory only, zero disk writes) | Optional path to an append-only JSONL run registry so `run_id` records survive server restarts |
| `FPV_SSH_HOST` / `FPV_REMOTE_ENV` / `FPV_REMOTE_TMP` | `testhost` / `~/fv-tools/env.sh` / `/tmp/ai4fpv_jobs` | Optional SSH offload to a Linux host you configure yourself; unused unless a tool is called with `target="testhost"` |

## Manual Registration (if you do not use the installer)

```json
{
  "mcpServers": {
    "fpv-mcp": {
      "type": "stdio",
      "command": "<path to python.exe>",
      "args": ["-m", "fpv_mcp.server"],
      "env": {
        "PYTHONPATH": "<this folder>",
        "FPV_OSS_CAD_DIR": "<folder containing bin\\yosys.exe>"
      }
    }
  }
}
```

Copy or link `skills\rtl-fpv-workflow` into the agent's skills directory (`~/.claude/skills`, `~/.copilot/skills` or `<project>/.github/skills`).

## Folder Layout

| Path | Contents |
|---|---|
| `fpv_mcp\` | MCP server and engines (server, sby, sec, mutation, vcd, installer, ...) |
| `skills\rtl-fpv-workflow\` | `SKILL.md` (rules + workflow) and 5 reference guides (patterns, solvers, SEC, certificates, sign-off) |
| `examples\demo_fifo\` | Self-contained formal verification and equivalence-checking demo |
| `scripts\` | `install_ai4fpv.cmd` / `.ps1` |
| `tests\test_fpv_mcp.py` | End-to-end and evidence regression tests; also the installation self-check |
| `FEEDBACK_TEMPLATE.md` | How to report a problem |
| `LICENSE` | MIT License |

## Reporting Problems

This toolkit has had few users so far, and their reports are what improves it. When something goes wrong or is awkward, fill in `FEEDBACK_TEMPLATE.md`.

Open an issue in the repository and paste it there; remove anything confidential about your design first.

The `generated_sby` / `generated_ys` from the failing call and the `log_file` it names are the most useful attachments.
