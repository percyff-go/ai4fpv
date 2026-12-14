"""End-to-end local verification suite for AI4FPV against the local OSS CAD Suite (no SSH calls)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from fpv_mcp.runner import cleanup_all_retained
from fpv_mcp.server import (
    fv_analyze_design,
    fv_check_mutation,
    fv_env_check,
    fv_export_yosys_netlist,
    fv_generate_report,
    fv_inspect_cex,
    fv_list_models,
    fv_prove_per_property,
    fv_run_sby,
    fv_run_sec_netlist,
    fv_run_sec_rtl,
    mcp,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = REPO_ROOT / "examples" / "demo_fifo"
SYNC_FIFO = str(DEMO_DIR / "sync_fifo.sv")
SYNC_FIFO_REF = str(DEMO_DIR / "sync_fifo_refactored.sv")
FV_SYNC_FIFO = str(DEMO_DIR / "fv_sync_fifo.sv")


class TestAI4FPVLocalE2E(unittest.TestCase):
    @classmethod
    def tearDownClass(cls) -> None:
        # Ensure zero leftover temp logs/traces on local PC
        cleanup_all_retained()

    def test_01_env_and_models_and_mcp_registration(self) -> None:
        env = fv_env_check(check_remote=False)
        self.assertIsNotNone(env["oss_cad_dir"])
        self.assertTrue(env["tools"]["yosys"]["available"])
        self.assertTrue(env["tools"]["sby"]["available"])
        self.assertTrue(env["tools"]["yosys-abc"]["available"])
        self.assertNotIn("remote", env)

        models = fv_list_models()
        for m in models["models"]:
            self.assertTrue(Path(m["path"]).exists(), f"Listed model file does not exist: {m['path']}")
        # Built-in models are an optional add-on; with none installed the tool must say so.
        if models["count"] == 0:
            self.assertIn("extra_prim_files", models["note"])

        # Verify MCP server registered all 14 tools
        tools = list(mcp._tool_manager.list_tools())
        tool_names = {t.name for t in tools}
        expected = {
            "fv_verify_certificate",
            "fv_env_check",
            "fv_list_models",
            "fv_analyze_design",
            "fv_run_sby",
            "fv_prove_per_property",
            "fv_inspect_cex",
            "fv_run_sec_rtl",
            "fv_run_sec_netlist",
            "fv_run_synplify",
            "fv_check_mutation",
            "fv_export_yosys_netlist",
            "fv_generate_report",
            "fv_job_status",
            "fv_job_cancel",
        }
        self.assertTrue(expected.issubset(tool_names), f"Missing tools: {expected - tool_names}")

    def test_02_analyze_design(self) -> None:
        res = fv_analyze_design(files=[SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo")
        self.assertTrue(res["ok"], f"analyze failed: {res}")
        self.assertGreater(res["total_ff_bits"], 0)
        self.assertGreaterEqual(res["formal_checks"]["assert_count"], 5)
        self.assertGreaterEqual(res["formal_checks"]["cover_count"], 3)

    def test_03_sby_cover_and_bmc_and_cex_inspect(self) -> None:
        # 1. Cover must pass and reach witness steps (uses default smtbmc bitwuzla engine)
        cov = fv_run_sby(
            files=[SYNC_FIFO, FV_SYNC_FIFO],
            top="fv_sync_fifo",
            mode="cover",
            depth=15,
            keep_traces=False,
        )
        self.assertEqual(cov["status"], "PASS", f"cover failed: {cov}")
        self.assertEqual(cov["engine"], "smtbmc bitwuzla")
        self.assertIsNotNone(cov["max_cover_step"])
        self.assertGreaterEqual(cov["max_cover_step"], 4)

        # 1b. Verify fallback from bitwuzla -> boolector when bitwuzla is absent locally
        from fpv_mcp.config import FPVConfig
        from fpv_mcp.sby_engine import generate_sby_text

        class _NoBitwuzlaConfig(FPVConfig):
            def has_tool(self, name: str) -> bool:
                return name == "boolector"

        fb_cfg = _NoBitwuzlaConfig()
        self.assertEqual(fb_cfg.default_smt_solver(), "boolector")
        self.assertEqual(fb_cfg.resolve_smt_engine("smtbmc bitwuzla"), "smtbmc boolector")
        _, fb_sby = generate_sby_text([SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo", config=fb_cfg)
        self.assertIn("\n[engines]\nsmtbmc boolector\n", fb_sby)

        # 2. BMC with insufficient depth triggers warning
        bmc_short = fv_run_sby(
            files=[SYNC_FIFO, FV_SYNC_FIFO],
            top="fv_sync_fifo",
            mode="bmc",
            depth=3,
            required_min_depth=cov["max_cover_step"],
            keep_traces=False,
        )
        self.assertEqual(bmc_short["status"], "PASS")
        self.assertTrue(
            any("does not exceed required_min_depth" in w for w in bmc_short["warnings"]),
            f"Expected depth warning, got: {bmc_short['warnings']}",
        )

        # 3. Deliberate bug produces CEX trace -> inspect with fv_inspect_cex
        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_bug_"))
        try:
            buggy = tmp / "sync_fifo.sv"
            src = Path(SYNC_FIFO).read_text(encoding="utf-8")
            # Break full definition so overflow occurs
            buggy.write_text(src.replace("cnt_q == DEPTH[ADDR_W:0]", "1'b0"), encoding="utf-8")
            cex_run = fv_run_sby(
                files=[str(buggy), FV_SYNC_FIFO],
                top="fv_sync_fifo",
                mode="bmc",
                depth=10,
                keep_traces=True,
            )
            self.assertEqual(cex_run["status"], "FAIL", f"Expected FAIL on buggy FIFO: {cex_run}")
            self.assertGreater(len(cex_run["trace_files"]), 0)
            cex_info = fv_inspect_cex(
                vcd_path=cex_run["trace_files"][0],
                signals=["rst_n", "wr_en", "full", "count"],
            )
            self.assertTrue(cex_info["ok"], f"inspect_cex failed: {cex_info}")
            self.assertEqual(cex_info["trace_type"], "bmc_cex")
            self.assertIn("| step |", cex_info["table_markdown"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_04_prove_per_property_abc_pdr(self) -> None:
        res = fv_prove_per_property(
            files=[SYNC_FIFO, FV_SYNC_FIFO],
            top="fv_sync_fifo",
            per_property_timeout_sec=60,
        )
        self.assertTrue(res["ok"], f"per-property prove failed: {res}")
        self.assertGreaterEqual(res["summary"].get("PROVED", 0), 3)
        self.assertEqual(res["summary"].get("DISPROVED", 0), 0)
        self.assertEqual(res["summary"].get("TIMEOUT", 0), 0)

    def test_05_sec_rtl_and_netlist(self) -> None:
        # RTL vs refactored RTL (state re-encoded wrap-pointer FIFO -> auto escalates to auto_dprove)
        sec_ok = fv_run_sec_rtl(
            gold_files=[SYNC_FIFO],
            gate_files=[SYNC_FIFO_REF],
            top_module="sync_fifo",
            method="auto",
        )
        self.assertTrue(sec_ok["ok"], f"SEC RTL-vs-RTL failed: {sec_ok}")
        self.assertEqual(sec_ok["verdict"], "EQUIVALENT")
        self.assertEqual(sec_ok["method"], "auto_dprove")

        # Negative SEC test: corrupt refactored FIFO -> must report NOT_EQUIVALENT
        tmp_neg = Path(tempfile.mkdtemp(prefix="ai4fpv_test_sec_neg_"))
        try:
            bad_ref = tmp_neg / "sync_fifo_refactored.sv"
            bad_ref.write_text(
                Path(SYNC_FIFO_REF).read_text(encoding="utf-8").replace(
                    "wr_ptr_ext - rd_ptr_ext", "wr_ptr_ext + rd_ptr_ext"
                ),
                encoding="utf-8",
            )
            sec_neg = fv_run_sec_rtl(
                gold_files=[SYNC_FIFO],
                gate_files=[str(bad_ref)],
                top_module="sync_fifo",
                method="auto",
            )
            self.assertFalse(sec_neg["ok"], f"Expected SEC to fail on broken RTL: {sec_neg}")
            self.assertEqual(sec_neg["verdict"], "NOT_EQUIVALENT")
            self.assertEqual(sec_neg["method"], "auto_dprove")
        finally:
            shutil.rmtree(tmp_neg, ignore_errors=True)

    def test_06_mutation_and_export_and_report(self) -> None:
        # Targeted mutation must be CAUGHT
        mut = fv_check_mutation(
            files=[SYNC_FIFO, FV_SYNC_FIFO],
            top="fv_sync_fifo",
            strategy="targeted",
            mutations=[
                {
                    "name": "drop_wr_full_guard",
                    "file": "sync_fifo.sv",
                    "find": "wire do_wr = wr_en && !full;",
                    "replace": "wire do_wr = wr_en;",
                }
            ],
            depth=12,
            engine="smtbmc boolector",
        )
        self.assertTrue(mut["ok"], f"Targeted mutation failed: {mut}")
        self.assertEqual(mut["caught"], 1)

        # Random Yosys mutation coverage sample
        mut_cov = fv_check_mutation(
            files=[SYNC_FIFO, FV_SYNC_FIFO],
            top="fv_sync_fifo",
            strategy="random",
            target_module="sync_fifo",
            num_mutations=6,
            depth=10,
        )
        self.assertTrue(mut_cov["ok"], f"Random mutation coverage failed: {mut_cov}")
        self.assertGreater(mut_cov["caught"], 0)

        # Export Yosys netlist (with splitnets=True for EBMC compatibility)
        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_export_"))
        try:
            out_v = tmp / "sync_fifo_yosys.v"
            exp = fv_export_yosys_netlist(
                files=[SYNC_FIFO],
                top="sync_fifo",
                output_path=str(out_v),
                splitnets=True,
            )
            self.assertTrue(exp["ok"], f"Export failed: {exp}")
            self.assertTrue(out_v.exists())
            self.assertGreater(out_v.stat().st_size, 100)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        # Standardized sign-off report + cleanup
        rep = fv_generate_report(
            module_name="sync_fifo",
            frontend="slang",
            proof_type="Per-Property ABC PDR (Unbounded)",
            bridging_status="Option C: slang + lint clean",
            parameters_used={"DATA_W": 8, "DEPTH": 4},
            production_extrapolation="DEPTH=4 exercises empty/partial/full/wrap-around.",
            assumptions=["Reset active on cycle 0"],
            results_table=[
                {"name": "a_data_order", "engine": "abc pdr", "depth": "unbounded", "verdict": "PROVED", "elapsed_sec": 0.4}
            ],
            cover_max_step=5,
            mutation_summary="1/1 targeted caught",
            cleanup_temp_traces=True,
        )
        self.assertTrue(rep["ok"])
        self.assertIn("# Formal Verification Sign-off Report: `sync_fifo`", rep["report_markdown"])

    def test_07_qa_regressions(self) -> None:
        from fpv_mcp.sec_engine import audit_netlist_primitives, prep_synplify_vm
        from fpv_mcp.vcd_cex import inspect_cex
        from fpv_mcp.yosys_utils import lint_semantic_divergence

        # 1. prep_synplify_vm arbitrary hex-width INITVAL + escaped IDs in audit_netlist_primitives + INV
        hex80 = "0123456789ABCDEF" * 5
        vm_sample = (
            'module \\top_escaped (input a, output y);\n'
            '  wire n1;\n'
            '  INV u_inv (.A(a), .Z(n1));\n'
            f'  LUT4 #(.INITVAL_0F("0x{hex80}"), .INIT("0x55AA")) \\u_lut[0] (.A(n1), .Z(y));\n'
            'endmodule\n'
        )
        converted, n_repl = prep_synplify_vm(vm_sample)
        self.assertEqual(n_repl, 2)
        self.assertIn(f".INITVAL_0F(320'h{hex80})", converted)
        self.assertIn(".INIT(16'h55AA)", converted)

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_qa_"))
        try:
            vm_path = tmp / "escaped.vm"
            vm_path.write_text(vm_sample, encoding="utf-8")
            # A local two-cell library keeps this check independent of the optional models/ folder.
            prim_path = tmp / "mini_prims.v"
            prim_path.write_text(
                "module INV (input A, output Z); assign Z = ~A; endmodule\n"
                "module LUT4 (input A, B, C, D, output Z);\n"
                "  parameter [15:0] INIT = 16'h0000; assign Z = INIT[{D, C, B, A}];\n"
                "endmodule\n",
                encoding="utf-8",
            )
            audit = audit_netlist_primitives(vm_path, [prim_path])
            self.assertTrue(audit["ok"], f"Audit failed on escaped IDs / INV: {audit}")
            self.assertIn("INV", audit["covered_by_libs"])

            # 2. lint_semantic_divergence ignores /* ... */ block comments and catches unsized 'x
            sv_lint = tmp / "lint_case.sv"
            sv_lint.write_text(
                "module m(input logic a, output logic [3:0] y);\n"
                "  /* commented out: y = 4'bx; initial y = 0; */\n"
                "  always_comb y = a ? 4'd1 : 'x;\n"
                "endmodule\n",
                encoding="utf-8",
            )
            hazards = lint_semantic_divergence([sv_lint])
            self.assertTrue(any(h["rule"] == "x_assignment" and h["line"] == 3 for h in hazards), hazards)
            self.assertFalse(any(h["line"] == 2 for h in hazards), hazards)

            # 3. BMC depth guard off-by-one: depth == required_min_depth must trigger warning
            bmc_warn = fv_run_sby(
                files=[SYNC_FIFO, FV_SYNC_FIFO],
                top="fv_sync_fifo",
                mode="bmc",
                depth=4,
                required_min_depth=4,
                engine="smtbmc boolector",
                keep_traces=False,
            )
            self.assertTrue(
                any("does not exceed required_min_depth" in w for w in bmc_warn["warnings"]),
                f"Expected off-by-one depth warning: {bmc_warn['warnings']}",
            )

            # 4. miter_dprove with assume(...) constraint (verifies ABC `fold` + separate gold/gate elab)
            miter_sv = tmp / "miter_fifo.sv"
            miter_sv.write_text(
                "module miter_fifo (\n"
                "    input logic clk, input logic rst_n,\n"
                "    input logic wr_en, input logic [7:0] wr_data,\n"
                "    input logic rd_en\n"
                ");\n"
                "    logic [7:0] rd_g, rd_t;\n"
                "    logic full_g, empty_g, full_t, empty_t;\n"
                "    logic [2:0] cnt_g, cnt_t;\n"
                "    sync_fifo_gold u_gold (\n"
                "        .clk(clk), .rst_n(rst_n), .wr_en(wr_en), .wr_data(wr_data),\n"
                "        .rd_en(rd_en), .rd_data(rd_g), .full(full_g), .empty(empty_g), .count(cnt_g)\n"
                "    );\n"
                "    sync_fifo u_gate (\n"
                "        .clk(clk), .rst_n(rst_n), .wr_en(wr_en), .wr_data(wr_data),\n"
                "        .rd_en(rd_en), .rd_data(rd_t), .full(full_t), .empty(empty_t), .count(cnt_t)\n"
                "    );\n"
                "    reg f_init = 1'b0;\n"
                "    always @(posedge clk) f_init <= 1'b1;\n"
                "    always @(*) if (!f_init) assume (!rst_n);\n"
                "    always @(posedge clk) if (f_init && rst_n) begin\n"
                "        assert (full_g == full_t && empty_g == empty_t && cnt_g == cnt_t && rd_g == rd_t);\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            sec_miter = fv_run_sec_rtl(
                gold_files=[SYNC_FIFO],
                gate_files=[SYNC_FIFO_REF],
                top_module="sync_fifo",
                method="miter_dprove",
                miter_file=str(miter_sv),
                miter_top="miter_fifo",
            )
            self.assertTrue(sec_miter["ok"], f"miter_dprove with assume failed: {sec_miter}")
            self.assertEqual(sec_miter["verdict"], "EQUIVALENT")

            # 5. inspect_cex only_changing_signals filters BEFORE max_signals truncation
            vcd_file = tmp / "changing.vcd"
            vcd_file.write_text(
                "$timescale 1ns $end\n"
                "$scope module top $end\n"
                "$var wire 1 ! const_a $end\n"
                "$var wire 1 \" const_b $end\n"
                "$var wire 1 # const_c $end\n"
                "$var wire 1 $ toggling_sig $end\n"
                "$upscope $end\n"
                "$enddefinitions $end\n"
                "#0\n0!\n0\"\n1#\n0$\n"
                "#10\n1$\n",
                encoding="utf-8",
            )
            cex_info = inspect_cex(vcd_file, max_signals=2, only_changing_signals=True)
            self.assertTrue(cex_info["ok"])
            self.assertEqual(cex_info["displayed_signals"], ["top.toggling_sig"])
            self.assertIn("top.toggling_sig", cex_info["step_0_state"])
            self.assertEqual(cex_info["final_step_state"]["top.toggling_sig"], "1")
            self.assertEqual(cex_info["table_markdown"].splitlines()[-2:], ["| 0 | 0 |", "| 1 | 1 |"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_08_sec_multiclock_valid_qual_and_cex_vcd(self) -> None:
        from fpv_mcp.runner import cleanup_all_retained

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_sec2_"))
        try:
            gold_sv = tmp / "dual_pipe_gold.sv"
            gate_sv = tmp / "dual_pipe_gate.sv"
            bad_gate_sv = tmp / "dual_pipe_bad.sv"

            gold_sv.write_text(
                "module dual_pipe (\n"
                "    input  logic       wclk,\n"
                "    input  logic       wrst,\n"
                "    input  logic       rclk,\n"
                "    input  logic       rrst,\n"
                "    input  logic       in_valid,\n"
                "    input  logic [7:0] in_data,\n"
                "    output logic       out_valid,\n"
                "    output logic [7:0] out_d\n"
                ");\n"
                "    logic       v_q;\n"
                "    logic [7:0] d_q;\n"
                "    always_ff @(posedge wclk) begin\n"
                "        if (wrst) v_q <= 1'b0;\n"
                "        else      v_q <= in_valid;\n"
                "    end\n"
                "    always_ff @(posedge wclk) begin\n"
                "        if (in_valid) d_q <= in_data ^ 8'h5A;\n"
                "    end\n"
                "    always_ff @(posedge rclk) begin\n"
                "        if (rrst) out_valid <= 1'b0;\n"
                "        else      out_valid <= v_q;\n"
                "    end\n"
                "    always_ff @(posedge rclk) begin\n"
                "        if (v_q) out_d <= d_q;\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            # Gate encodes v_q inverted and writes garbage to out_d whenever !v_q
            gate_sv.write_text(
                "module dual_pipe (\n"
                "    input  logic       wclk,\n"
                "    input  logic       wrst,\n"
                "    input  logic       rclk,\n"
                "    input  logic       rrst,\n"
                "    input  logic       in_valid,\n"
                "    input  logic [7:0] in_data,\n"
                "    output logic       out_valid,\n"
                "    output logic [7:0] out_d\n"
                ");\n"
                "    logic       v_n_q;\n"
                "    logic [7:0] d_q;\n"
                "    always_ff @(posedge wclk) begin\n"
                "        if (wrst) v_n_q <= 1'b1;\n"
                "        else      v_n_q <= ~in_valid;\n"
                "    end\n"
                "    always_ff @(posedge wclk) begin\n"
                "        if (in_valid) d_q <= in_data ^ 8'h5A;\n"
                "        else          d_q <= 8'hEE;\n"
                "    end\n"
                "    always_ff @(posedge rclk) begin\n"
                "        if (rrst) out_valid <= 1'b0;\n"
                "        else      out_valid <= ~v_n_q;\n"
                "    end\n"
                "    always_ff @(posedge rclk) begin\n"
                "        if (~v_n_q) out_d <= d_q;\n"
                "        else        out_d <= 8'h99;\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            bad_gate_sv.write_text(
                gate_sv.read_text(encoding="utf-8").replace("8'h5A", "8'h5B"),
                encoding="utf-8",
            )

            # Equivalent when out_d is qualified by out_valid
            eq = fv_run_sec_rtl(
                gold_files=[str(gold_sv)],
                gate_files=[str(gate_sv)],
                top_module="dual_pipe",
                method="auto_dprove",
                reset_cycles=2,
                valid_qualified_outputs={"out_valid": ["out_d"]},
                keep_traces=False,
            )
            self.assertTrue(eq["ok"], f"Multi-clock valid-qualified SEC failed: {eq}")
            self.assertEqual(eq["verdict"], "EQUIVALENT")
            self.assertEqual(set(eq["clocks_unified"]), {"wclk", "rclk"})
            self.assertEqual(set(eq["resets_constrained"]), {"wrst", "rrst"})

            # Real 1-bit bug must return NOT_EQUIVALENT and emit inspectable sec_cex.vcd
            neq = fv_run_sec_rtl(
                gold_files=[str(gold_sv)],
                gate_files=[str(bad_gate_sv)],
                top_module="dual_pipe",
                method="auto_dprove",
                reset_cycles=2,
                valid_qualified_outputs={"out_valid": ["out_d"]},
                keep_traces=True,
            )
            self.assertFalse(neq["ok"])
            self.assertEqual(neq["verdict"], "NOT_EQUIVALENT")
            self.assertTrue(neq.get("trace_files"), f"Expected sec_cex.vcd trace_files: {neq}")
            vcd_path = neq["trace_files"][0]
            self.assertTrue(Path(vcd_path).exists())
            cex = fv_inspect_cex(vcd_path=vcd_path, only_changing_signals=True)
            self.assertTrue(cex["ok"], f"fv_inspect_cex failed on SEC CEX VCD: {cex}")
            self.assertGreaterEqual(cex["total_steps"], 2)
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_09_sby_depth_guard_and_per_prop_fallback(self) -> None:
        from unittest import mock
        from fpv_mcp import sby_engine

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_sby4_"))
        try:
            # 1. Existing .sby file must enforce required_min_depth via parsed [options]
            sby_file = tmp / "shallow_bmc.sby"
            sby_file.write_text(
                "[options]\n"
                "mode bmc\n"
                "depth 4\n\n"
                "[engines]\n"
                "smtbmc boolector\n\n"
                "[script]\n"
                "read -sv sync_fifo.sv fv_sync_fifo.sv\n"
                "prep -top fv_sync_fifo\n\n"
                "[files]\n"
                f"{SYNC_FIFO}\n"
                f"{FV_SYNC_FIFO}\n",
                encoding="utf-8",
            )
            res = fv_run_sby(
                sby_file=str(sby_file),
                required_min_depth=6,
                keep_traces=False,
            )
            self.assertEqual(res["mode"], "bmc")
            self.assertEqual(res["depth"], 4)
            self.assertTrue(
                any("does not exceed required_min_depth" in w for w in res["warnings"]),
                f"Expected depth guard warning for existing .sby: {res}",
            )

            # 2. Per-property fallback chain: force primary ABC PDR & dprove to UNDECIDED and verify Pono proves it
            def fake_abc(target_aig, idx, subcmd, cwd, timeout_sec, config):
                return ("UNDECIDED", 0.01, None, None)

            with mock.patch.object(sby_engine, "_run_abc_property", side_effect=fake_abc):
                pp = fv_prove_per_property(
                    files=[SYNC_FIFO, FV_SYNC_FIFO],
                    top="fv_sync_fifo",
                    property_indices=[0],
                    per_property_timeout_sec=30,
                    fallback_engines=["abc dprove", "pono ic3bits"],
                )
            self.assertTrue(pp["ok"], f"Fallback to pono failed: {pp}")
            self.assertEqual(pp["summary"].get("PROVED"), 1)
            prop0 = pp["properties"][0]
            self.assertEqual(prop0["verdict"], "PROVED")
            self.assertEqual(prop0["engine_used"], "pono ic3bits")
            self.assertEqual([a["engine"] for a in prop0["attempts"]], ["abc pdr", "abc dprove", "pono ic3bits"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_10_installer_roundtrip(self) -> None:
        import json
        from fpv_mcp.installer import install_skill, merge_mcp_config, uninstall_all

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_inst_"))
        try:
            dest_skill = tmp / "skills" / "rtl-fpv-workflow"
            dest_mcp = tmp / "mcp-config.json"
            # Pre-seed an unrelated MCP server to guarantee safe merge/uninstall
            dest_mcp.write_text(
                json.dumps({"mcpServers": {"other-tool": {"command": "node", "args": ["x.js"]}}}, indent=2),
                encoding="utf-8",
            )

            # Dry-run must not create skill or modify config
            plan_skill = install_skill(dest_skill, link_mode="copy", dry_run=True)
            plan_mcp = merge_mcp_config(dest_mcp, dry_run=True)
            self.assertEqual(plan_skill["status"], "planned")
            self.assertEqual(plan_mcp["status"], "planned")
            self.assertFalse(dest_skill.exists())
            self.assertNotIn("fpv-mcp", json.loads(dest_mcp.read_text(encoding="utf-8"))["mcpServers"])

            # Real install (auto -> junction on Windows)
            inst_skill = install_skill(dest_skill, link_mode="auto", dry_run=False)
            inst_mcp = merge_mcp_config(dest_mcp, dry_run=False)
            self.assertEqual(inst_skill["status"], "installed")
            self.assertTrue((dest_skill / "SKILL.md").exists())
            self.assertEqual(inst_mcp["status"], "updated")
            merged = json.loads(dest_mcp.read_text(encoding="utf-8"))["mcpServers"]
            self.assertIn("other-tool", merged)
            self.assertIn("fpv-mcp", merged)
            self.assertEqual(merged["fpv-mcp"]["args"], ["-m", "fpv_mcp.server"])

            # Clean uninstall removes fpv-mcp & skill without touching other-tool
            un = uninstall_all(dest_skill, dest_mcp, dry_run=False)
            self.assertTrue(un["removed_skill"])
            self.assertTrue(un["removed_mcp_entry"])
            self.assertFalse(dest_skill.exists())
            after = json.loads(dest_mcp.read_text(encoding="utf-8"))["mcpServers"]
            self.assertIn("other-tool", after)
            self.assertNotIn("fpv-mcp", after)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_11_claude_review_soundness_regressions(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_sound_"))
        try:
            # F1: Harness with regular output ports + mixed true & false assertions
            f1_sv = tmp / "pp_mixed_out.sv"
            f1_sv.write_text(
                "module pp_mixed_out (\n"
                "    input  logic       clk,\n"
                "    input  logic       rst_n,\n"
                "    input  logic       en,\n"
                "    output logic [3:0] q,\n"
                "    output logic       ovf\n"
                ");\n"
                "    logic [3:0] cnt;\n"
                "    always_ff @(posedge clk) begin\n"
                "        if (!rst_n) cnt <= 4'd0;\n"
                "        else if (en) cnt <= cnt + 4'd1;\n"
                "    end\n"
                "    assign q   = cnt;\n"
                "    assign ovf = &cnt;\n"
                "    reg f_init = 1'b0;\n"
                "    always @(posedge clk) f_init <= 1'b1;\n"
                "    always @(*) if (!f_init) assume (!rst_n);\n"
                "    always @(posedge clk) if (f_init && rst_n) begin\n"
                "        a_true_mirror: assert (q == cnt);\n"
                "        a_false_never7: assert (cnt != 4'd7);\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            pp = fv_prove_per_property(
                files=[str(f1_sv)],
                top="pp_mixed_out",
                per_property_timeout_sec=30,
                fallback_engines=[],
            )
            self.assertTrue(pp["ok"])
            self.assertFalse(pp["all_proved"])
            self.assertFalse(pp["all_selected_proved"])
            self.assertEqual(pp["total_properties"], 2)
            by_name = {p["property"]: p for p in pp["properties"]}
            self.assertIn(by_name["a_true_mirror"]["verdict"], ("PROVED", "TRIVIAL_PROVED"))
            self.assertEqual(by_name["a_false_never7"]["verdict"], "DISPROVED")
            self.assertIsNotNone(by_name["a_false_never7"]["cex_frame"])
            self.assertGreaterEqual(by_name["a_false_never7"]["cex_frame"], 7)
            self.assertIn("delete -output", pp.get("generated_ys", ""))

            # F2a: Tautological assertion with output ports must score 0% caught in random mutation
            f2_taut = tmp / "mut_taut.sv"
            f2_taut.write_text(
                "module mut_taut (\n"
                "    input  logic       clk,\n"
                "    input  logic       rst_n,\n"
                "    input  logic       en,\n"
                "    output logic [3:0] q\n"
                ");\n"
                "    logic [3:0] cnt;\n"
                "    always_ff @(posedge clk) begin\n"
                "        if (!rst_n) cnt <= 4'd0;\n"
                "        else if (en) cnt <= cnt + 4'd1;\n"
                "    end\n"
                "    assign q = cnt;\n"
                "    reg f_init = 1'b0;\n"
                "    always @(posedge clk) f_init <= 1'b1;\n"
                "    always @(*) if (!f_init) assume (!rst_n);\n"
                "    always @(posedge clk) if (f_init && rst_n) begin\n"
                "        a_trivial: assert (1'b1 || (q == cnt));\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            mut_t = fv_check_mutation(
                files=[str(f2_taut)],
                top="mut_taut",
                strategy="random",
                target_module="mut_taut",
                num_mutations=8,
                depth=10,
            )
            self.assertEqual(mut_t["caught"], 0, f"Tautological assertion falsely caught mutations: {mut_t}")
            self.assertEqual(mut_t["detection_rate_pct"], 0.0)

            # F2b: Broken baseline must fail closed with BASELINE_FAILED
            mut_bad_base = fv_check_mutation(
                files=[str(f1_sv)],
                top="pp_mixed_out",
                strategy="targeted",
                mutations=[{"name": "noop", "file": "pp_mixed_out.sv", "find": "cnt + 4'd1", "replace": "cnt + 4'd2"}],
                depth=10,
                engine="smtbmc boolector",
            )
            self.assertFalse(mut_bad_base["ok"])
            self.assertEqual(mut_bad_base["verdict"], "BASELINE_FAILED")

            # F2c: expected_assertion mismatch must report WRONG_ASSERTION_CAUGHT
            mut_wrong = fv_check_mutation(
                files=[SYNC_FIFO, FV_SYNC_FIFO],
                top="fv_sync_fifo",
                strategy="targeted",
                mutations=[
                    {
                        "name": "wrong_expect",
                        "file": "sync_fifo.sv",
                        "find": "wire do_wr = wr_en && !full;",
                        "replace": "wire do_wr = wr_en;",
                        "expected_assertion": "a_nonexistent_prop_xyz",
                    }
                ],
                depth=12,
                engine="smtbmc boolector",
            )
            self.assertFalse(mut_wrong["ok"])
            self.assertEqual(mut_wrong["results"][0]["verdict"], "WRONG_ASSERTION_CAUGHT")

            # F3 + F4: Run Registry binding & property_sources breakdown
            self.assertIn("run_id", pp)
            rep_verified = fv_generate_report(
                module_name="pp_mixed_out",
                run_ids=[pp["run_id"]],
                property_sources={"a_true_mirror": "spec:REQ-1", "a_false_never7": "impl"},
                frontend="slang",
                proof_type="Per-Property ABC PDR",
                bridging_status="Minimum pre-synthesis check only",
                parameters_used={},
                production_extrapolation="N/A",
                assumptions=["rst_n=0 at cycle 0"],
            )
            self.assertTrue(rep_verified["ok"])
            self.assertTrue(rep_verified["verified_from_registry"])
            self.assertIn("filled in by the MCP server from its records", rep_verified["report_markdown"])
            self.assertNotIn("amper", rep_verified["report_markdown"])
            self.assertIn(pp["run_id"], rep_verified["report_markdown"])
            self.assertIn("a_true_mirror", rep_verified["report_markdown"])
            self.assertIn("spec:REQ-1", rep_verified["report_markdown"])

            # Rechecking only the passing assertion must not hide the failing run.
            passing = by_name["a_true_mirror"]["index"]
            args = dict(files=[str(f1_sv)], top="pp_mixed_out", fallback_engines=[])
            partial = fv_prove_per_property(**args, property_indices=[passing, passing])
            self.assertTrue(partial["all_selected_proved"])
            self.assertFalse(partial["all_proved"])
            self.assertEqual((partial["checked_properties"], partial["total_properties"]), (1, 2))
            self.assertEqual(len(partial["properties"]), 1)
            self.assertTrue(any("1/2" in w for w in partial["warnings"]))
            report = fv_generate_report(
                module_name="pp_mixed_out", run_ids=[partial["run_id"]], frontend="slang",
                proof_type="PDR", bridging_status="None", parameters_used={}, production_extrapolation="n/a",
                assumptions=[], property_sources={"a_true_mirror": "spec:REQ-1"},
                cover_max_step=999, mutation_summary="manual mutation PASS",
            )
            self.assertTrue(report["verified_from_registry"])
            self.assertIn(pp["run_id"], report["omitted_run_ids"])
            self.assertIn("Partial proof scope", report["report_markdown"])
            self.assertIn("1/2", report["report_markdown"])
            self.assertNotIn("manual mutation PASS", report["report_markdown"])
            self.assertIn("Max Cover Step**: N/A", report["report_markdown"])
            for invalid in ([], [-1], [passing, 2]):
                with self.assertRaisesRegex(ValueError, "property_indices"):
                    fv_prove_per_property(**args, property_indices=invalid)

            rep_manual = fv_generate_report(
                module_name="manual_only",
                frontend="slang",
                proof_type="BMC",
                bridging_status="None",
                parameters_used={},
                production_extrapolation="N/A",
                assumptions=[],
                results_table=[{"name": "p0", "engine": "abc", "depth": "10", "verdict": "PROVED", "elapsed_sec": 0.1}],
            )
            self.assertFalse(rep_manual["verified_from_registry"])
            self.assertIn("UNVERIFIED MANUAL SUMMARY", rep_manual["report_markdown"])

            # F5.3: Real inferred latch detection via Yosys $dlatch
            latch_sv = tmp / "latch_dut.sv"
            latch_sv.write_text(
                "module latch_dut(input logic en, input logic [3:0] d, output logic [3:0] q);\n"
                "    always @(*) if (en) q = d;\n"
                "endmodule\n",
                encoding="utf-8",
            )
            latch_res = fv_analyze_design(files=[str(latch_sv)], top="latch_dut")
            self.assertTrue(latch_res["ok"])
            self.assertGreater(latch_res["inferred_latch_count"], 0, f"Latch not detected: {latch_res}")
            self.assertTrue(any(h["rule"] == "inferred_latch" for h in latch_res["semantic_hazards"]))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_13_acceptance_defects_aux_files_and_explicit_no_reset(self) -> None:
        """Acceptance defects #4 (analyze_design aux_files) and #2 (reset_signals=[])."""
        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_acc_"))
        try:
            # --- Defect #4: $readmemh ROM tables must be staged for fv_analyze_design ---
            # The table lives in a different directory from the HDL: Yosys also searches the
            # source file's own directory, so a .mem next to the .sv would pass without staging.
            (tmp / "data").mkdir()
            mem = tmp / "data" / "rom_tbl.mem"
            mem.write_text("\n".join(f"{(i * 7 + 3) & 0xFF:02x}" for i in range(16)) + "\n", encoding="utf-8")
            rom_sv = tmp / "rom_dut.sv"
            rom_sv.write_text(
                "module rom_dut (\n"
                "    input  logic       clk,\n"
                "    input  logic [3:0] addr,\n"
                "    output logic [7:0] q\n"
                ");\n"
                "    logic [7:0] rom [0:15];\n"
                '    initial $readmemh("rom_tbl.mem", rom);\n'
                "    always_ff @(posedge clk) q <= rom[addr];\n"
                "    always @(posedge clk) a_q_known: assert (q !== 8'hxx || 1'b1);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            for fe in ("auto", "yosys_sv"):
                unstaged = fv_analyze_design(files=[str(rom_sv)], top="rom_dut", frontend=fe)
                self.assertFalse(unstaged["ok"], f"expected failure without the ROM table ({fe}): {unstaged}")
                via_aux = fv_analyze_design(files=[str(rom_sv)], top="rom_dut", frontend=fe, aux_files=[str(mem)])
                self.assertTrue(via_aux["ok"], f"analyze with aux_files failed ({fe}): {via_aux}")
                via_files = fv_analyze_design(files=[str(rom_sv), str(mem)], top="rom_dut", frontend=fe)
                self.assertTrue(via_files["ok"], f"analyze with .mem in files failed ({fe}): {via_files}")
            with self.assertRaises(FileNotFoundError):
                fv_analyze_design(files=[str(rom_sv)], top="rom_dut", aux_files=[str(tmp / "missing.mem")])

            # --- Defect #2: reset_signals=[] must disable name-based reset auto-detection ---
            cnt_sv = tmp / "rst_cnt.sv"
            cnt_sv.write_text(
                "module rst_cnt (\n"
                "    input  logic       clk,\n"
                "    input  logic       rst,\n"
                "    input  logic       en,\n"
                "    output logic [3:0] q\n"
                ");\n"
                "    always_ff @(posedge clk) begin\n"
                "        if (rst)     q <= 4'd0;\n"
                "        else if (en) q <= q + 4'd1;\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            common = dict(
                gold_files=[str(cnt_sv)],
                gate_files=[str(cnt_sv)],
                top_module="rst_cnt",
                method="auto_dprove",
                keep_traces=False,
            )
            auto = fv_run_sec_rtl(**common)
            self.assertEqual(auto["verdict"], "EQUIVALENT", f"auto reset SEC failed: {auto}")
            self.assertEqual(auto["actual_miter_mode"], "reset_aware_sv")
            self.assertEqual(auto["resets_constrained"], ["rst"])

            no_rst = fv_run_sec_rtl(**common, reset_signals=[])
            self.assertEqual(no_rst["verdict"], "EQUIVALENT", f"explicit no-reset SEC failed: {no_rst}")
            self.assertEqual(no_rst["actual_miter_mode"], "unconstrained_zero_init")
            self.assertTrue(any("as requested" in w for w in no_rst["warnings"]), no_rst["warnings"])
            self.assertFalse(any("Fell back" in w for w in no_rst["warnings"]), no_rst["warnings"])
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_14_field_report_usability_regressions(self) -> None:
        """Field-report items: log size, ABC witness failure, probes, sby options, EOL, CEX table, jobs."""
        import os
        import subprocess
        import sys
        import time

        from fpv_mcp.sby_engine import _parse_sby_output, condense_sby_log, generate_sby_text
        from fpv_mcp.server import fv_job_cancel, fv_job_status

        # --- M3: an ABC counterexample followed by a witness-conversion crash is still a FAIL ---
        abc_log = (
            "SBY 10:00:00 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] engine_0: Output 1 of miter \"m\" was asserted in frame 55.\n"
            "SBY 10:00:01 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] engine_0: AssertionError\n"
            "SBY 10:00:01 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] DONE (ERROR, rc=16)\n"
        )
        self.assertEqual(_parse_sby_output(abc_log)["abc_cex_frame"], 55)

        # --- M2: prefixes, copy records and per-step lines are removed from the returned log ---
        noisy = "".join(
            f"SBY 10:00:0{i % 10} [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] engine_0: ##   0:00:00  Checking assertions in step {i}..\n"
            for i in range(40)
        )
        noisy = (
            "SBY 10:00:00 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] Copy 'C:\\a\\x.sv' to 'C:\\T\\ai4fpv_sby_ab12_x\\sby_out\\src\\x.sv'.\n"
            "SBY 10:00:00 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] base: Warning: Wire top.\\p_x [1] is used but has no driver.\n"
            "SBY 10:00:00 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] base: Warning: Wire top.\\p_x [0] is used but has no driver.\n"
            + noisy
            + "SBY 10:00:09 [C:\\T\\ai4fpv_sby_ab12_x\\sby_out] DONE (PASS, rc=0)\n"
        )
        short = condense_sby_log(noisy, 30)
        self.assertNotIn("SBY 10:00", short)
        self.assertNotIn("Copy '", short)
        self.assertEqual(short.count("no driver"), 1)
        self.assertIn("step progress lines omitted", short)
        self.assertLessEqual(len(short.splitlines()), 30)
        self.assertEqual(_parse_sby_output(noisy)["undriven_wires"], ["p_x"])

        # --- M7 / M8: skip, extra options and `vcd off` reach the generated .sby ---
        _, sby_txt = generate_sby_text(
            [SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo", skip=5, write_vcd=False, extra_options=["append 2"]
        )
        opts = sby_txt.split("[engines]")[0]
        for needle in ("skip 5", "vcd off", "append 2"):
            self.assertIn(needle, opts)
        with self.assertRaises(ValueError):
            generate_sby_text([SYNC_FIFO], top="x", extra_options=["depth 99"])
        with self.assertRaises(ValueError):
            generate_sby_text([SYNC_FIFO], top="x", mode="prove", skip=3)

        # --- Acceptance defect #3: `expect fail` success must be distinguishable from a real failure ---
        exp_tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_exp_"))
        try:
            reach_sv = exp_tmp / "reach.sv"
            reach_sv.write_text(
                "module reach(input logic clk);\n"
                " reg [3:0] c = 4'd0;\n"
                " always @(posedge clk) c <= c + 4'd1;\n"
                " always @(posedge clk) a_never5: assert (c != 4'd5);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            base = dict(files=[str(reach_sv)], top="reach", mode="bmc", engine="smtbmc boolector", keep_traces=False)
            plain = fv_run_sby(**base, depth=12)
            self.assertEqual((plain["status"], plain["expected_status"], plain["expectation_met"]), ("FAIL", "pass", False))
            self.assertIsNone(plain["status_note"])
            reached = fv_run_sby(**base, depth=12, expect="fail")
            self.assertEqual((reached["status"], reached["expectation_met"]), ("FAIL", True))
            self.assertIn("not an unexpected failure", reached["status_note"])
            not_reached = fv_run_sby(**base, depth=3, expect="fail")
            self.assertEqual((not_reached["status"], not_reached["expectation_met"]), ("PASS", False))
            self.assertIn("did NOT occur", not_reached["status_note"])
            passed = fv_run_sby(**base, depth=3)
            self.assertEqual((passed["status"], passed["expectation_met"], passed["status_note"]), ("PASS", True, None))

            # The same through an existing multi-task .sby file with a per-task `expect`
            sby = exp_tmp / "reach.sby"
            sby.write_text(
                "[tasks]\nreach\nsafe\n\n[options]\nmode bmc\nreach: depth 12\nreach: expect fail\nsafe: depth 3\n\n"
                "[engines]\nsmtbmc boolector\n\n[script]\nread -formal -sv reach.sv\nprep -top reach\n\n[files]\nreach.sv\n",
                encoding="utf-8",
            )
            via_file = fv_run_sby(sby_file=str(sby), task="reach", keep_traces=False)
            self.assertEqual(
                (via_file["status"], via_file["expected_status"], via_file["expectation_met"]), ("FAIL", "fail", True)
            )
            safe = fv_run_sby(sby_file=str(sby), task="safe", keep_traces=False)
            self.assertEqual((safe["status"], safe["expected_status"], safe["expectation_met"]), ("PASS", "pass", True))

            rep = fv_generate_report(
                module_name="reach", run_ids=[reached["run_id"], not_reached["run_id"], plain["run_id"]],
                frontend="slang", proof_type="BMC", bridging_status="None", parameters_used={},
                production_extrapolation="N/A", assumptions=[],
            )["report_markdown"]
            self.assertIn("FAIL (expected: fail)", rep)
            self.assertIn("PASS (UNEXPECTED: task declared expect fail)", rep)
        finally:
            shutil.rmtree(exp_tmp, ignore_errors=True)

        # --- Acceptance defect #5: every per-property result carries its source location, so an
        # unlabelled assertion (opaque `$18`-style name under slang) can still be found ---
        src_tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_src_"))
        try:
            (src_tmp / "d.sv").write_text(
                "module d(input logic clk, input logic rst, output logic [3:0] c);\n"
                " always_ff @(posedge clk) if (rst) c <= 0; else c <= c + 4'd1;\n"
                " always_ff @(posedge clk) if (!rst) assert (c <= 4'd15);\n"  # d.sv:3, unlabelled, in the DUT
                "endmodule\n",
                encoding="utf-8",
            )
            (src_tmp / "fv.sv").write_text(
                "module fv(input logic clk, input logic rst);\n"
                " logic [3:0] c;\n"
                " d dut(.*);\n"
                " reg i = 1'b1; always @(posedge clk) i <= 1'b0;\n"
                " always @(*) if (i) assume (rst);\n"
                " always @(posedge clk) if (!rst && !i) begin\n"
                "   assert (c != 4'd9);\n"  # fv.sv:7, unlabelled, false
                "   a_named: assert (c <= 4'd15);\n"  # fv.sv:8, labelled, true
                " end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            for fe in ("slang", "yosys_sv"):
                pp = fv_prove_per_property(
                    files=[str(src_tmp / "d.sv"), str(src_tmp / "fv.sv")], top="fv", frontend=fe, fallback_engines=[]
                )
                by_src = {p["src"]: p for p in pp["properties"]}
                self.assertEqual(set(by_src), {"d.sv:3", "fv.sv:7", "fv.sv:8"}, f"[{fe}] {pp['properties']}")
                self.assertEqual(by_src["fv.sv:7"]["verdict"], "DISPROVED", f"[{fe}] {by_src['fv.sv:7']}")
                self.assertEqual(by_src["fv.sv:8"]["property"], "a_named")
                # Both true properties compare a 4-bit value against 15, so they may fold to a constant.
                self.assertIn(by_src["fv.sv:8"]["verdict"], ("PROVED", "TRIVIAL_PROVED"))
                self.assertIn(by_src["d.sv:3"]["verdict"], ("PROVED", "TRIVIAL_PROVED"))
        finally:
            shutil.rmtree(src_tmp, ignore_errors=True)

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_field_"))
        try:
            dut = tmp / "cnt.sv"
            dut.write_bytes(
                b"module cnt(input logic clk, input logic rst, output logic o);\n"
                b" logic [3:0] c;\n"
                b" always_ff @(posedge clk) if (rst) c <= 0; else c <= c + 4'd1;\n"
                b" assign o = c[3];\nendmodule\n"
            )

            def harness(name: str, newline: bytes, limit: str = "4'd9") -> str:
                body = (
                    "module fv_cnt(input logic clk, input logic rst);\n"
                    " logic o;\n cnt dut(.clk(clk), .rst(rst), .o(o));\n"
                    " wire [3:0] p_c;\n wire p_unused;\n wire p_free;\n"
                    " reg f_pv = 1'b0;\n always @(posedge clk) f_pv <= 1'b1;\n"
                    " always @(*) if (!f_pv) assume (rst);\n"
                    " always @(posedge clk) if (f_pv) assume (!rst);\n"
                    "\n\n"
                    f" always @(posedge clk) if (f_pv && !rst) a_small: assert (p_c < {limit});\n"  # line 13
                    " always @(posedge clk) c_o: cover (o && !p_free);\n"
                    "endmodule\n"
                )
                p = tmp / name
                p.write_bytes(body.encode().replace(b"\n", newline))
                return str(p)

            probes = {"p_c": "dut.c", "p_unused": "dut.o"}

            # --- M6 / M9 / S4: unused probe wire needs no `keep`; doubled-CR files keep real line
            # numbers; a declared-but-unbound probe (`p_free`) fails by default (strict_probes=True)
            # and emits a warning when strict_probes=False.
            for fe in ("auto", "yosys_sv"):
                for nl_name, nl in (("lf", b"\n"), ("crcrlf", b"\r\r\n")):
                    run = fv_run_sby(
                        files=[str(dut), harness(f"fv_{nl_name}.sv", nl)],
                        top="fv_cnt", mode="bmc", depth=14, engine="smtbmc boolector",
                        frontend=fe, probes=probes, strict_probes=False,
                    )
                    self.assertEqual(run["status"], "FAIL", f"{fe}/{nl_name}: {run}")
                    srcs = [f.get("src", "") for f in run["failed_assertions"]]
                    self.assertTrue(any(f"fv_{nl_name}.sv:13." in s for s in srcs), f"{fe}/{nl_name}: {srcs}")
                    self.assertTrue(any("p_free" in w and "p_c" not in w for w in run["warnings"]), run["warnings"])
                    self.assertEqual(
                        any("irregular line endings" in w for w in run["warnings"]), nl_name == "crcrlf", run["warnings"]
                    )
            self.assertTrue(run["log_file"] and Path(run["log_file"]).exists())
            self.assertNotIn("ai4fpv_sby_", run["log_tail"])

            # --- M4: one row per cycle, caller's column order, witness hidden, unmatched reported ---
            cex = fv_inspect_cex(
                vcd_path=run["trace_files"][0], signals=["p_c", "fv_cnt.rst", "nosuch"], aliases={"p_c": "cnt"},
                changes_only=False,
            )
            self.assertEqual(cex["displayed_signals"], ["fv_cnt.p_c", "fv_cnt.rst"])
            self.assertEqual(cex["unmatched_patterns"], ["nosuch"])
            self.assertEqual(cex["sampling"], "one row per clock cycle")
            self.assertEqual(cex["table_markdown"].splitlines()[0], "| step | cnt | fv_cnt.rst |")
            self.assertEqual(cex["rows_shown"], cex["total_steps"])
            self.assertLessEqual(cex["total_steps"], 14)  # NOT doubled by half-cycle rows
            win = fv_inspect_cex(vcd_path=run["trace_files"][0], signals=["p_c"], start_step=4, end_step=6)
            self.assertEqual([ln.split("|")[1].strip() for ln in win["table_markdown"].splitlines()[2:]], ["4", "5", "6"])
            capped = fv_inspect_cex(vcd_path=run["trace_files"][0], signals=["p_c"], max_steps=4)
            self.assertIn("start_step=", capped["omitted_steps"])

            # --- M8: keep_traces=False writes no VCD ---
            quiet = fv_run_sby(
                files=[str(dut), harness("fv_q.sv", b"\n")], top="fv_cnt", mode="bmc", depth=14,
                engine="smtbmc boolector", probes=probes, keep_traces=False, skip=2, strict_probes=False,
            )
            self.assertEqual(quiet["status"], "FAIL")
            self.assertEqual(quiet["trace_files"], [])
            self.assertNotIn("--dump-vcd", quiet["log_tail"])

            # --- M1 / M5: background job reports progress, and cancel kills the process tree ---
            job = fv_run_sby(
                files=[str(dut), harness("fv_long.sv", b"\n", "5'd16")], top="fv_cnt", mode="bmc", depth=200000,
                engine="smtbmc boolector", probes=probes, background=True, timeout_sec=600, strict_probes=False,
            )
            self.assertEqual(job["state"], "RUNNING")
            progress = None
            for _ in range(60):
                time.sleep(0.5)
                st = fv_job_status(job["job_id"])
                self.assertEqual(st["state"], "RUNNING", f"long job ended early: {st}")
                if st.get("max_bmc_step"):
                    progress = st["max_bmc_step"]
                    break
            self.assertTrue(progress, "background job never reported a BMC step")
            cancelled = fv_job_cancel(job["job_id"])
            self.assertEqual(cancelled["state"], "DONE", cancelled)
            final = fv_job_status(job["job_id"])
            self.assertEqual(final["result"]["status"], "CANCELLED")
            self.assertGreaterEqual(final["result"]["max_bmc_step"], progress)
            self.assertIn("run_id", final["result"])

            # --- M1: solvers must not outlive a killed MCP server process (Windows Job Object) ---
            if os.name == "nt":
                pid_file = tmp / "child.pid"
                child_code = (
                    "import os,time;open(r'%s','w').write(str(os.getpid()));time.sleep(120)" % pid_file
                )
                parent_code = (
                    "import sys; sys.path.insert(0, r'%s');"
                    "from fpv_mcp.runner import run_command;"
                    "run_command([sys.executable, '-c', %r], timeout_sec=200)" % (REPO_ROOT, child_code)
                )
                parent = subprocess.Popen([sys.executable, "-c", parent_code])
                try:
                    for _ in range(100):
                        if pid_file.exists() and pid_file.read_text().strip():
                            break
                        time.sleep(0.1)
                    child_pid = int(pid_file.read_text().strip())

                    def alive(pid: int) -> bool:
                        out = subprocess.run(
                            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True
                        ).stdout
                        return str(pid) in out

                    self.assertTrue(alive(child_pid))
                    parent.kill()  # kills ONLY the parent, like a client tearing down the server
                    parent.wait(timeout=10)
                    for _ in range(50):
                        if not alive(child_pid):
                            break
                        time.sleep(0.1)
                    self.assertFalse(alive(child_pid), "child process survived its killed parent")
                finally:
                    if parent.poll() is None:
                        parent.kill()
                    if pid_file.exists():
                        subprocess.run(["taskkill", "/F", "/PID", pid_file.read_text().strip()], capture_output=True)
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_15_deadlock_template_from_skill_reference(self) -> None:
        """The deadlock pattern in property_patterns.md must work exactly as documented."""
        import re

        doc = (REPO_ROOT / "skills" / "rtl-fpv-workflow" / "references" / "property_patterns.md").read_text(
            encoding="utf-8"
        )
        m = re.search(r"// BEGIN deadlock-template\n(.*?)// END deadlock-template", doc.replace("\r\n", "\n"), re.S)
        self.assertIsNotNone(m, "deadlock-template markers not found in property_patterns.md")
        template = m.group(1)

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_dl_"))
        try:
            dut = tmp / "pipe2.sv"
            dut.write_text(
                "module pipe2 #(parameter bit BUG = 1'b0) (\n"
                "    input  logic clk, input logic rst_n,\n"
                "    input  logic s_valid, output logic s_ready, input logic [7:0] s_data,\n"
                "    output logic m_valid, input logic m_ready, output logic [7:0] m_data\n"
                ");\n"
                "    logic v1; logic [7:0] d1;\n"
                "    // BUG: a specific payload waiting in stage 1 behind an empty stage 2 never advances\n"
                "    wire jam  = BUG && v1 && (d1 == 8'hA5) && !m_valid;\n"
                "    wire adv2 = (!m_valid || m_ready) && !jam;\n"
                "    wire adv1 = !v1 || adv2;\n"
                "    assign s_ready = adv1;\n"
                "    always_ff @(posedge clk) begin\n"
                "        if (!rst_n) begin v1 <= 1'b0; m_valid <= 1'b0; end\n"
                "        else begin\n"
                "            if (adv2) begin m_valid <= v1; m_data <= d1; end\n"
                "            if (adv1) begin v1 <= s_valid; d1 <= s_data; end\n"
                "        end\n"
                "    end\n"
                "endmodule\n",
                encoding="utf-8",
            )
            harness = tmp / "fv_pipe2.sv"
            harness.write_text(
                "module fv_pipe2 #(parameter bit BUG = 1'b0) (\n"
                "    input logic clk, input logic rst_n,\n"
                "    input logic s_valid, input logic [7:0] s_data, input logic m_ready\n"
                ");\n"
                "    logic s_ready, m_valid; logic [7:0] m_data;\n"
                "    pipe2 #(.BUG(BUG)) dut (.*);\n"
                "    reg f_past_valid = 1'b0;\n"
                "    always @(posedge clk) f_past_valid <= 1'b1;\n"
                "    always @(*) if (!f_past_valid) assume (!rst_n);\n"
                "    always @(posedge clk) if (f_past_valid) assume (rst_n);\n"
                + template
                + "endmodule\n",
                encoding="utf-8",
            )
            files = [str(dut), str(harness)]
            for fe in ("auto", "yosys_sv"):
                common = dict(files=files, top="fv_pipe2", engine="smtbmc boolector", frontend=fe, keep_traces=False)

                cov = fv_run_sby(**common, mode="cover", depth=12, params={"BUG": 0})
                self.assertEqual(cov["status"], "PASS", f"[{fe}] covers unreachable on the good design: {cov}")
                reached = " ".join(c["name"] + c["src"] for c in cov["covers_reached"])
                self.assertEqual(len(cov["covers_reached"]), 2, f"[{fe}] expected c_pending and c_drained: {reached}")

                good = fv_run_sby(**common, mode="bmc", depth=30, params={"BUG": 0})
                self.assertEqual(good["status"], "PASS", f"[{fe}] false deadlock on the good design: {good}")
                self.assertEqual(good["warnings"], [])

                bad = fv_run_sby(**common, mode="bmc", depth=30, params={"BUG": 1})
                self.assertEqual(bad["status"], "FAIL", f"[{fe}] jammed design was not caught: {bad}")
                failed = " ".join(str(f) for f in bad["failed_assertions"])
                self.assertIn("a_no_deadlock", failed)
                self.assertNotIn("a_acct", failed)

            # The good design is also proved unbounded, so the pattern is usable beyond BMC.
            proved = fv_prove_per_property(files=files, top="fv_pipe2", params={"BUG": 0})
            self.assertTrue(proved["all_proved"], f"deadlock template not provable on the good design: {proved}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_16_client_cancel_and_parallel_jobs(self) -> None:
        """A cancelled MCP request must stop its solvers; background jobs must run in parallel."""
        import asyncio
        import os
        import subprocess
        import sys
        import time

        from fpv_mcp.server import fv_job_cancel, fv_job_status

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_cx_"))
        try:
            sv = tmp / "longrun.sv"
            sv.write_text(
                "module longrun(input logic clk, input logic rst);\n"
                " logic [31:0] c;\n"
                " always_ff @(posedge clk) if (rst) c <= 0; else c <= c + 1;\n"
                " reg i = 1'b1; always @(posedge clk) i <= 1'b0;\n"
                " always @(*) if (i) assume (rst);\n"
                " always @(posedge clk) if (!rst) a: assert (c != 32'hffffffff);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            args = dict(files=[str(sv)], top="longrun", mode="bmc", depth=200000, engine="smtbmc boolector",
                        keep_traces=False)

            # --- Two background jobs make progress at the same time ---
            jobs = [fv_run_sby(**args, timeout_sec=120, background=True)["job_id"] for _ in range(2)]
            try:
                deadline = time.monotonic() + 40
                both = False
                while time.monotonic() < deadline and not both:
                    time.sleep(0.5)
                    both = all((fv_job_status(j).get("max_bmc_step") or 0) > 0 for j in jobs)
                self.assertTrue(both, "two background jobs did not both report progress concurrently")
            finally:
                for j in jobs:
                    fv_job_cancel(j)
            for j in jobs:
                self.assertEqual(fv_job_status(j)["result"]["status"], "CANCELLED")

            # --- A client that cancels a blocking call must not leave solvers running ---
            try:
                from mcp import ClientSession, StdioServerParameters
                from mcp.client.stdio import stdio_client
            except ImportError:
                self.skipTest("mcp client API not available")

            def descendants(root_pid: int) -> list[str]:
                out = subprocess.run(
                    ["powershell", "-NoProfile", "-Command",
                     "Get-CimInstance Win32_Process | ForEach-Object { '{0},{1},{2}' -f $_.ProcessId,$_.ParentProcessId,$_.Name }"],
                    capture_output=True, text=True,
                ).stdout.split()
                kids: dict[str, list[tuple[str, str]]] = {}
                for row in out:
                    parts = row.split(",")
                    if len(parts) == 3:
                        kids.setdefault(parts[1], []).append((parts[0], parts[2]))
                found, stack = [], [str(root_pid)]
                while stack:
                    for pid, name in kids.get(stack.pop(), []):
                        found.append(name.lower())
                        stack.append(pid)
                return found

            def python_pids() -> set[int]:
                out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq python.exe", "/NH", "/FO", "CSV"],
                                     capture_output=True, text=True).stdout
                return {int(l.split('","')[1]) for l in out.splitlines() if l.startswith('"python')}

            async def scenario() -> tuple[list[str], list[str], float]:
                before = python_pids()
                params = StdioServerParameters(
                    command=sys.executable, args=["-m", "fpv_mcp.server"],
                    env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
                )
                async with stdio_client(params) as (r, w):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        server_pids = python_pids() - before
                        # Three blocking calls sent together must overlap, not queue.
                        t0 = time.monotonic()
                        await asyncio.gather(*[
                            session.call_tool("fv_run_sby", {**args, "timeout_sec": 6}) for _ in range(3)
                        ])
                        together = time.monotonic() - t0
                        task = asyncio.create_task(session.call_tool("fv_run_sby", {**args, "timeout_sec": 90}))
                        await asyncio.sleep(5)
                        running = [n for p in server_pids for n in descendants(p)]
                        task.cancel()
                        try:
                            await task
                        except BaseException:
                            pass
                        await asyncio.sleep(4)
                        left = [n for p in server_pids for n in descendants(p)]
                        return running, left, together

            if os.name == "nt":
                running, left, together = asyncio.run(scenario())
                solver_names = ("boolector.exe", "yosys-smtbmc.exe", "sby.exe")
                self.assertTrue(any(n in running for n in solver_names), f"solver never started: {running}")
                self.assertFalse(any(n in left for n in solver_names), f"solvers survived client cancel: {left}")
                self.assertLess(together, 14, f"three 6s calls took {together:.1f}s: the server ran them serially")
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_17_induction_constants_and_input_drift(self) -> None:
        """A register parked at an unreachable value must stay visible; edited inputs must be reported."""
        from fpv_mcp.run_registry import DEFAULT_REGISTRY, hash_input_files

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_drift_"))
        try:
            # 1. Induction trace whose unreachable part (st == 3) never changes during the trace.
            sv = tmp / "stuck.sv"
            sv.write_text(
                "module stuck (input logic clk, input logic rst, output logic [1:0] st, output logic [3:0] cnt);\n"
                "  always_ff @(posedge clk) begin\n"
                "    if (rst) begin st <= 2'd0; cnt <= 4'd0; end\n"
                "    else begin\n"
                "      cnt <= cnt + 4'd1;\n"
                "      case (st)\n"
                "        2'd0: st <= 2'd1;\n"
                "        2'd1: st <= 2'd2;\n"
                "        2'd2: st <= 2'd0;\n"
                "        default: st <= st;\n"
                "      endcase\n"
                "    end\n"
                "  end\n"
                "  logic f_past_valid = 1'b0;\n"
                "  always_ff @(posedge clk) f_past_valid <= 1'b1;\n"
                "  always_comb if (!f_past_valid) assume (rst);\n"
                "  a_no_bad: assert property (@(posedge clk) disable iff (rst) !(st == 2'd3 && cnt == 4'd15));\n"
                "endmodule\n",
                encoding="utf-8",
            )
            res = fv_run_sby(files=[str(sv)], top="stuck", mode="prove", depth=5, keep_traces=True)
            self.assertTrue(res["induction_failed"])
            induct = [t for t in res.get("trace_files", []) if "induct" in Path(t).name]
            self.assertTrue(induct, f"expected an induction counterexample: {res}")

            cex = fv_inspect_cex(vcd_path=induct[0], signals=["st", "cnt"], only_changing_signals=True)
            self.assertEqual(cex["trace_type"], "k_induction_cex")
            self.assertNotIn("stuck.st", cex["step_0_state"])  # filtered from the table ...
            self.assertEqual(cex["step_0_constant_signals"], {"stuck.st": "11"})  # ... but not lost
            self.assertEqual(cex["constant_signals_omitted"], 0)
            self.assertIn("step_0_constant_signals", cex["diagnosis_hint"])

            unfiltered = fv_inspect_cex(vcd_path=induct[0], signals=["st", "cnt"])
            self.assertEqual(unfiltered["step_0_state"]["stuck.st"], "11")
            self.assertNotIn("step_0_constant_signals", unfiltered)

            # 2. Files that share a name (gold / gate of an equivalence check) keep separate digests.
            (tmp / "gold").mkdir()
            (tmp / "gate").mkdir()
            gold, gate = tmp / "gold" / "top.sv", tmp / "gate" / "top.sv"
            gold.write_text("module top; endmodule\n", encoding="utf-8")
            gate.write_text("module top; wire w; endmodule\n", encoding="utf-8")
            hashes = hash_input_files([str(gold), str(gate), str(gold), str(sv)])
            self.assertEqual(set(hashes), {"gold/top.sv", "gate/top.sv", "stuck.sv"})
            self.assertNotEqual(hashes["gold/top.sv"], hashes["gate/top.sv"])

            # 3. A harness edited between two listed runs is reported; unchanged inputs are not.
            def record(mode: str) -> str:
                fake = {"mode": mode, "status": "PASS", "engine": "smtbmc", "depth": 5, "elapsed_sec": 0.1}
                return DEFAULT_REGISTRY.record("fv_run_sby", result=fake, input_files=[str(sv), str(gold)])["run_id"]

            report_args = dict(
                module_name="stuck", frontend="slang", proof_type="BMC", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            cover_run, bmc_run = record("cover"), record("bmc")
            same = fv_generate_report(run_ids=[cover_run, bmc_run], **report_args)
            self.assertEqual((same["input_drift"], same["warnings"]), ([], []))
            self.assertNotIn("differs between runs", same["report_markdown"])

            sv.write_text(sv.read_text(encoding="utf-8") + "// harness edited after the cover run\n", encoding="utf-8")
            prove_run = record("prove")
            mixed = fv_generate_report(run_ids=[cover_run, bmc_run, prove_run], **report_args)
            self.assertEqual([d["file"] for d in mixed["input_drift"]], ["stuck.sv"])
            by_runs = [v["run_ids"] for v in mixed["input_drift"][0]["versions"]]
            self.assertEqual(by_runs, [[cover_run, bmc_run], [prove_run]])
            self.assertEqual(len(mixed["warnings"]), 1)
            self.assertIn("Input drift: `stuck.sv`", mixed["report_markdown"])
            self.assertIn("`stuck.sv`=**differs between runs**", mixed["report_markdown"])

            final_only = fv_generate_report(run_ids=[prove_run], **report_args)
            self.assertEqual(final_only["warnings"], [])
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_18_per_property_reuse_of_proved_assertions(self) -> None:
        """Open assertions are retried with the proved ones as constraints; nothing unproved is ever assumed."""
        from unittest import mock

        from fpv_mcp import sby_engine

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_reuse_"))
        try:
            # 1. The AIGER rewrite itself, on a hand-written model: 2 bad states, 1 constraint.
            src, dst = tmp / "in.aig", tmp / "out.aig"
            src.write_bytes(b"aig 1 1 0 0 0 2 1\n2\n3\n2\ni0 x\nc\ncomment\n")
            self.assertIsNone(sby_engine._write_chained_aiger(src, dst, [1]))
            # bad literal 3 -> constraint literal 2; bad section and everything after it untouched
            self.assertEqual(dst.read_bytes(), b"aig 1 1 0 0 0 2 2\n2\n3\n2\n2\ni0 x\nc\ncomment\n")
            self.assertIn("outside", sby_engine._write_chained_aiger(src, dst, [2]))
            src.write_bytes(b"aig 1 1 0 0 0 1 0 1 0\n2\n")
            self.assertIn("justice", sby_engine._write_chained_aiger(src, dst, [0]))
            src.write_bytes(b"aag 1 1 0 0 0 1\n2\n")
            self.assertIn("not a binary", sby_engine._write_chained_aiger(src, dst, [0]))

            # 2. a == b and a <= 8 are provable; a != 5 and b != 5 are false (5 is reached).
            sv = tmp / "reuse.sv"
            sv.write_text(
                "module reuse (input logic clk, input logic rst, input logic en);\n"
                "  logic [3:0] a, b;\n"
                "  always_ff @(posedge clk) begin\n"
                "    if (rst) begin a <= 4'd0; b <= 4'd0; end\n"
                "    else if (en) begin\n"
                "      a <= (a == 4'd8) ? 4'd0 : a + 4'd1;\n"
                "      b <= (b == 4'd8) ? 4'd0 : b + 4'd1;\n"
                "    end\n"
                "  end\n"
                "  logic f_past_valid = 1'b0;\n"
                "  always_ff @(posedge clk) f_past_valid <= 1'b1;\n"
                "  always_comb if (!f_past_valid) assume (rst);\n"
                "  h_eq:    assert property (@(posedge clk) disable iff (rst) a == b);\n"
                "  h_rng:   assert property (@(posedge clk) disable iff (rst) a <= 4'd8);\n"
                "  a_goal:  assert property (@(posedge clk) disable iff (rst) b != 4'd12);\n"
                "  a_false: assert property (@(posedge clk) disable iff (rst) a != 4'd5);\n"
                "  a_dep:   assert property (@(posedge clk) disable iff (rst) b != 4'd5);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            args = dict(
                files=[str(sv)], top="reuse", fallback_engines=[], per_property_timeout_sec=60, reuse_proved=True
            )
            plain = fv_prove_per_property(**args)
            self.assertTrue(plain.get("ok"), plain)
            idx = {p["property"].split(".")[-1]: p["index"] for p in plain["properties"]}
            verdict = {p["property"].split(".")[-1]: p["verdict"] for p in plain["properties"]}
            self.assertEqual(set(idx), {"h_eq", "h_rng", "a_goal", "a_false", "a_dep"})
            self.assertEqual(
                verdict,
                {"h_eq": "PROVED", "h_rng": "PROVED", "a_goal": "PROVED", "a_false": "DISPROVED", "a_dep": "DISPROVED"},
            )
            # Nothing was open, so nothing was retried.
            self.assertEqual(plain["reuse_of_proved"], {"enabled": True, "rounds": []})

            real = sby_engine._run_abc_property

            def forced(first_round: dict[str, str]):
                """Replace the verdict of the named properties in the first round only."""

                def run(target_aig, i, subcmd, cwd, timeout_sec, config):
                    if Path(target_aig).name == "design_pp_fold.aig":
                        for name, v in first_round.items():
                            if i == idx[name]:
                                return v, 0.0, None, None
                    return real(target_aig, i, subcmd, cwd, timeout_sec, config)

                return run

            def by_name(res: dict) -> dict[str, dict]:
                return {p["property"].split(".")[-1]: p for p in res["properties"]}

            # 3. A property that timed out alone is retried with the proved ones as constraints.
            with mock.patch.object(sby_engine, "_run_abc_property", side_effect=forced({"a_goal": "TIMEOUT"})):
                res = fv_prove_per_property(**args)
            got = by_name(res)
            self.assertEqual(got["a_goal"]["verdict"], "PROVED")
            self.assertEqual(got["a_goal"]["reuse_round"], 1)
            self.assertEqual([a["verdict"] for a in got["a_goal"]["attempts"]], ["TIMEOUT", "PROVED"])
            self.assertNotIn("reuse_round", got["h_eq"])
            rounds = res["reuse_of_proved"]["rounds"]
            self.assertEqual(len(rounds), 1)
            self.assertEqual(rounds[0]["assumed_indices"], sorted([idx["h_eq"], idx["h_rng"]]))  # no DISPROVED one
            self.assertEqual(rounds[0]["retried_indices"], [idx["a_goal"]])
            self.assertEqual(rounds[0]["newly_proved"], [idx["a_goal"]])
            self.assertTrue(res["summary"].get("PROVED") == 3 and not res["all_proved"])
            report = fv_generate_report(
                module_name="reuse", run_ids=[res["run_id"]], frontend="slang", proof_type="PDR",
                bridging_status="None", parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertIn("proved assertions as constraints", report["report_markdown"])

            # 4. An open property is never assumed. a_false times out alone; if it were assumed,
            #    a_dep (false in the design) would come out proved in the retry. It must not.
            with mock.patch.object(
                sby_engine, "_run_abc_property", side_effect=forced({"a_false": "TIMEOUT", "a_dep": "TIMEOUT"})
            ):
                res = fv_prove_per_property(**args)
            got = by_name(res)
            rounds = res["reuse_of_proved"]["rounds"]
            self.assertNotIn(idx["a_false"], rounds[0]["assumed_indices"])
            self.assertNotIn(idx["a_dep"], rounds[0]["assumed_indices"])
            self.assertEqual(got["a_dep"]["verdict"], "DISPROVED")
            self.assertEqual(got["a_false"]["verdict"], "DISPROVED")
            self.assertEqual(rounds[0]["newly_proved"], [])

            # 5. The constraints really are in the retried model: with a_false wrongly reported as
            #    proved (forced here, never by the tool), a_dep follows from a != 5 and a == b.
            with mock.patch.object(
                sby_engine, "_run_abc_property", side_effect=forced({"a_false": "PROVED", "a_dep": "TIMEOUT"})
            ):
                res = fv_prove_per_property(**args)
            self.assertEqual(by_name(res)["a_dep"]["verdict"], "PROVED")

            # 6. Switched off (the default): the open property stays open and nothing is assumed.
            with mock.patch.object(sby_engine, "_run_abc_property", side_effect=forced({"a_goal": "TIMEOUT"})):
                res = fv_prove_per_property(**{**args, "reuse_proved": False})
            self.assertEqual(by_name(res)["a_goal"]["verdict"], "TIMEOUT")
            self.assertEqual(res["reuse_of_proved"], {"enabled": False, "rounds": []})
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_20_ric3_engine_plumbing(self) -> None:
        """rIC3 as a per-property engine: result decoding, and a clean fall-through where it is not installed."""
        from unittest import mock

        from fpv_mcp import sby_engine
        from fpv_mcp.config import DEFAULT_CONFIG

        # Exit codes follow the model-checking competition convention; 0 is not a proof.
        self.assertEqual(sby_engine._ric3_verdict(20), "PROVED")
        self.assertEqual(sby_engine._ric3_verdict(10), "DISPROVED")
        self.assertEqual(sby_engine._ric3_verdict(0), "ERROR")
        self.assertEqual(sby_engine._ric3_verdict(1), "ERROR")
        self.assertEqual(sby_engine._ric3_verdict(124), "TIMEOUT")
        self.assertEqual(sby_engine._ric3_verdict(20, timed_out=True), "TIMEOUT")
        parsed = sby_engine._parse_ric3_results(
            "noise\nRESULT p_3.aig 20 412\nRESULT p_7.aig 10 90\nRESULT p_9.aig 124 30003\nRESULT p_11.aig 1 5\n"
            "RESULT q_1.aig 20 1\nRESULT p_x.aig 20 1\n"
        )
        self.assertEqual(
            parsed, {3: ("PROVED", 0.412), 7: ("DISPROVED", 0.09), 9: ("TIMEOUT", 30.003), 11: ("ERROR", 0.005)}
        )
        self.assertIn("-e ic3", sby_engine._RIC3_REMOTE_SCRIPT)  # never the multi-process default
        self.assertNotIn("\r", sby_engine._RIC3_REMOTE_SCRIPT)

        with self.assertRaises(ValueError):
            fv_prove_per_property(files=[FV_SYNC_FIFO, SYNC_FIFO], top="fv_sync_fifo", target="somewhere")

        if DEFAULT_CONFIG.has_tool("rIC3"):
            self.skipTest("rIC3 is installed here; the fall-through below is for hosts without it")
        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_ric3_"))
        try:
            sv = tmp / "two.sv"
            sv.write_text(
                "module two (input logic clk, input logic rst);\n"
                "  logic [3:0] a;\n"
                "  always_ff @(posedge clk) if (rst) a <= 4'd0; else a <= (a == 4'd8) ? 4'd0 : a + 4'd1;\n"
                "  logic f_past_valid = 1'b0;\n"
                "  always_ff @(posedge clk) f_past_valid <= 1'b1;\n"
                "  always_comb if (!f_past_valid) assume (rst);\n"
                "  a_rng:  assert property (@(posedge clk) disable iff (rst) a <= 4'd8);\n"
                "  a_miss: assert property (@(posedge clk) disable iff (rst) a != 4'd5);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            real = sby_engine._run_abc_property

            def pdr_gives_up(target_aig, i, subcmd, cwd, timeout_sec, config):
                return ("TIMEOUT", 0.0, None, None) if subcmd == "pdr" else real(target_aig, i, subcmd, cwd, timeout_sec, config)

            with mock.patch.object(sby_engine, "_run_abc_property", side_effect=pdr_gives_up):
                res = fv_prove_per_property(files=[str(sv)], top="two", fallback_engines=["rIC3", "abc dprove"])
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(res["warnings"]), 1)
            self.assertIn("rIC3 was requested but is not in the local tool chain", res["warnings"][0])
            got = {p["property"].split(".")[-1]: p for p in res["properties"]}
            # The engines after rIC3 still ran, on what PDR had left open.
            self.assertEqual((got["a_rng"]["verdict"], got["a_rng"]["engine_used"]), ("PROVED", "abc dprove"))
            self.assertEqual((got["a_miss"]["verdict"], got["a_miss"]["engine_used"]), ("DISPROVED", "abc dprove"))
            self.assertEqual([a["engine"] for a in got["a_rng"]["attempts"]], ["abc pdr", "abc dprove"])

            plain = fv_prove_per_property(files=[str(sv)], top="two")
            self.assertEqual(plain["warnings"], [])
            self.assertEqual(plain["summary"], {"PROVED": 1, "DISPROVED": 1})
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_19_certificate_checker(self) -> None:
        """A proposed invariant is proved only if every obligation is refuted; a certificate cannot cheat."""
        from fpv_mcp import certificate_engine
        from fpv_mcp.server import fv_verify_certificate

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_cert_"))
        try:
            sv = tmp / "cnt9.sv"
            sv.write_text(
                "module cnt9 (input logic clk, input logic rst, input logic en);\n"
                "  logic [3:0] a, b;\n"
                "  always_ff @(posedge clk) begin\n"
                "    if (rst) begin a <= 4'd0; b <= 4'd0; end\n"
                "    else if (en) begin\n"
                "      a <= (a == 4'd8) ? 4'd0 : a + 4'd1;\n"
                "      b <= (b == 4'd8) ? 4'd0 : b + 4'd1;\n"
                "    end\n"
                "  end\n"
                "  logic f_past_valid = 1'b0;\n"
                "  always_ff @(posedge clk) f_past_valid <= 1'b1;\n"
                "  always_comb if (!f_past_valid) assume (rst);\n"
                "  a_goal:  assert property (@(posedge clk) disable iff (rst) !(a == 4'd3 && b == 4'd12));\n"
                "  a_false: assert property (@(posedge clk) disable iff (rst) a != 4'd5);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            defs = (
                "; a and b move together and stay in range\n"
                "(define-fun inv ((s |cnt9_s|)) Bool\n"
                "  (and (= (|cnt9_n a| s) (|cnt9_n b| s)) (bvule (|cnt9_n a| s) #x8)))\n"
                "(define-fun weak ((s |cnt9_s|)) Bool (bvule (|cnt9_n a| s) #x8))\n"
                "(define-fun wrong ((s |cnt9_s|)) Bool (= (|cnt9_n a| s) #x1))\n"
                "(define-fun drifts ((s |cnt9_s|)) Bool (bvule (|cnt9_n b| s) #xb))\n"
                "(define-fun lem_rng ((x |cnt9_s|) (y |cnt9_s|) (z |cnt9_s|)) Bool (bvule (|cnt9_n a| y) #x8))\n"
                "(define-fun lem_bad ((x |cnt9_s|) (y |cnt9_s|) (z |cnt9_s|)) Bool (= (|cnt9_n a| y) (|cnt9_n a| x)))\n"
            )

            def check(cert_text: str, invariant: str, prop: str = "a_goal", **kw) -> dict:
                cert = tmp / "cert.smt2"
                cert.write_text(cert_text, encoding="utf-8")
                return fv_verify_certificate(
                    files=[str(sv)], top="cnt9", property=prop, certificate_file=str(cert), invariant=invariant, **kw
                )

            # 1. A correct certificate, with either solver, with and without a step lemma.
            for solver in ("z3", "bitwuzla"):
                ok = check(defs, "inv", solver=solver)
                self.assertEqual((ok["ok"], ok["status"]), (True, "PROVED"), ok)
                self.assertEqual(ok["obligations_passed"][-2:], ["target in next frame", "invariant consecution"])
                self.assertEqual(ok["src"], "cnt9.sv:13")
                ok = check(defs, "inv", solver=solver, step_lemmas=["lem_rng"])
                self.assertEqual(ok["status"], "PROVED", ok)
                self.assertIn("lem_rng", ok["obligations_passed"])
            self.assertEqual(check(defs, "inv", prop="cnt9.sv:13")["status"], "PROVED")  # by file:line

            # 2. Each obligation, when it fails, is named and comes with the state values of one failing case.
            weak = check(defs, "weak", signals=["en"])
            self.assertEqual((weak["status"], weak["failed_obligation"]), ("NOT_PROVED", "target in next frame"))
            self.assertEqual(weak["registers_equal_in_all_states"]["a"], "#x3")
            self.assertEqual(weak["registers_equal_in_all_states"]["b"], "#xc")
            self.assertEqual(weak["state_values"]["x"]["weak"], "true")  # one-state functions are evaluated
            self.assertIn("en", weak["state_values"]["x"])  # and so are the signals asked for
            wrong = check(defs, "wrong")
            self.assertEqual((wrong["status"], wrong["failed_obligation"]), ("NOT_PROVED", "invariant initiation"))
            self.assertEqual(wrong["state_values"]["s2"]["a"], "#x0")
            drifts = check(defs, "drifts")
            self.assertEqual((drifts["status"], drifts["failed_obligation"]), ("NOT_PROVED", "invariant consecution"))
            self.assertEqual((drifts["state_values"]["x"]["b"], drifts["state_values"]["y"]["b"]), ("#xb", "#xc"))
            bad = check(defs, "inv", step_lemmas=["lem_rng", "lem_bad"])
            self.assertEqual((bad["status"], bad["failed_obligation"]), ("NOT_PROVED", "lem_bad"))
            self.assertIn("lem_rng", bad["obligations_passed"])

            # 3. A false property is never proved. Inside the reset window it is a reachable violation;
            #    beyond it the certificate fails at "target in next frame".
            real = check(defs, "inv", prop="a_false", warmup=8)
            self.assertEqual((real["status"], real["cex_step"]), ("DISPROVED", 7))
            bmc = fv_run_sby(files=[str(sv)], top="cnt9", mode="bmc", depth=9)
            self.assertEqual(bmc["status"], "FAIL")  # the unmodified tool agrees that it is reachable
            beyond = check(defs, "inv", prop="a_false")
            self.assertEqual((beyond["status"], beyond["failed_obligation"]), ("NOT_PROVED", "target in next frame"))

            # 4. A certificate may only define new functions. z3 would accept every one of these silently
            #    (it lets a define-fun shadow `not`), and the first three would then "prove" a_false.
            for cheat, expect in (
                (defs + "(assert false)\n", "only `define-fun`"),
                ("(define-fun inv ((s |cnt9_s|)) Bool true) (assert false)", "only `define-fun`"),
                (defs + "(define-fun not ((b Bool)) Bool b)\n", "`not` is already used"),
                (defs + "(define-fun cnt9_t ((s |cnt9_s|) (t |cnt9_s|)) Bool false)\n", "`cnt9_t` is already used"),
                (defs + "(define-fun |cnt9_a 0| ((s |cnt9_s|)) Bool true)\n", "plain identifier"),
                (defs + "(declare-fun k () Bool)\n", "only `define-fun`"),
                (defs + "(define-fun inv ((s |cnt9_s|)) Bool true)\n", "`inv` is already used"),
                (defs + "(define-fun open ((s |cnt9_s|)) Bool (and true\n", "unbalanced"),
                (defs + '(define-fun str () Bool (= "a"" (assert false) " "b"))\n', "string literals"),
            ):
                res = check(cheat, "inv", prop="a_false")
                self.assertFalse(res["ok"], cheat[-60:])
                self.assertNotIn("status", res)
                self.assertIn(expect, res["error"])
            # The driver's own negation is defined before the certificate is read and does not
            # depend on the name check above.
            script, checks = certificate_engine.render_checks(
                certificate_engine.build_obligations("cnt9", 0, "inv", ["lem"], 2)
            )
            self.assertNotIn("(not ", script)
            self.assertEqual(script.count("(check-sat)"), len(checks))
            self.assertEqual([c["check"] for c in checks][-3:], ["target in next frame", "lem", "invariant consecution"])
            self.assertLess(script.index("(|cnt9_a 0| |ai4fpv y|)"), script.index("|ai4fpv z|"))  # no lookahead

            # 5. Wrong requests are refused with the reason; a solver error is never a proof.
            self.assertIn("no assertion `a_nope`", check(defs, "inv", prop="a_nope")["error"])
            self.assertIn("takes one state", check(defs, "lem_rng")["error"])
            self.assertIn("not defined", check(defs, "missing")["error"])
            ints = defs + "(define-fun inv_i ((s |cnt9_s|)) Bool (<= (bv2int (|cnt9_n a| s)) 8))\n"
            self.assertEqual(check(ints, "inv", solver="bitwuzla")["status"], "ERROR")  # no Int in bitwuzla

            # 6. The report row says how the property was proved.
            done = check(defs, "inv", step_lemmas=["lem_rng"])
            report = fv_generate_report(
                module_name="cnt9", run_ids=[done["run_id"], weak["run_id"]], frontend="slang", proof_type="certificate",
                bridging_status="None", parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertIn("certificate `inv` + 1 step lemma(s), z3", report["report_markdown"])
            self.assertIn("NOT_PROVED (at: target in next frame)", report["report_markdown"])
            self.assertIn("cert.smt2", report["report_markdown"])  # the certificate is one of the hashed inputs
            self.assertEqual(report["input_drift"], [])  # both runs read the same certificate text
            other = check(defs + "; edited\n", "inv")
            report = fv_generate_report(
                module_name="cnt9", run_ids=[done["run_id"], other["run_id"]], frontend="slang",
                proof_type="certificate", bridging_status="None", parameters_used={},
                production_extrapolation="n/a", assumptions=[],
            )
            self.assertEqual([d["file"] for d in report["input_drift"]], ["cert.smt2"])
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_21_field_report_round2_fixes(self) -> None:
        """Round-2 field-report fixes: fast yw->vcd, probe/DUT split + strict_probes, ABC condensing,
        generated_sby dedup, cex_step consistency, CEX table readability, structured MCP errors."""
        import asyncio

        from fpv_mcp import sby_engine, server
        from fpv_mcp.server import fv_job_status

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_r2_"))
        try:
            # 1. DUT internal undriven wire vs top-level unbound probe + strict_probes + fast VCD + cex_step
            sv = tmp / "r2.sv"
            sv.write_text(
                "module sub_r2(input logic clk, input logic rst, output logic o, output logic dead_out);\n"
                "  logic [3:0] c;\n"
                "  always_ff @(posedge clk) if (rst) c <= 4'd0; else c <= c + 4'd1;\n"
                "  assign o = c[3];\n"
                "endmodule\n"
                "module fv_r2(input logic clk, input logic rst);\n"
                "  logic o, dead_out_w;\n"
                "  wire [3:0] p_q;\n"
                "  wire p_missing;\n"
                "  sub_r2 dut(.clk(clk), .rst(rst), .o(o), .dead_out(dead_out_w));\n"
                "  reg f_pv = 1'b0;\n"
                "  always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                "  always @(posedge clk) if (f_pv && !rst) a_lt5: assert (p_q < 4'd5 || p_missing);\n"
                "  always @(posedge clk) c_o: cover (o);\n"
                "endmodule\n",
                encoding="utf-8",
            )

            # strict_probes defaults to True and fails on top-level unbound `p_missing`
            strict_fail = fv_run_sby(
                files=[str(sv)], top="fv_r2", mode="bmc", depth=8, engine="smtbmc boolector",
                probes={"p_q": "dut.c"}, keep_traces=False,
            )
            self.assertEqual(strict_fail["status"], "ERROR", strict_fail)
            self.assertIn("p_missing", strict_fail["error"])
            self.assertIn("strict_probes=False", strict_fail["error"])
            # Compact input_digest returned instead of full per-file input_hashes map
            self.assertIn("input_digest", strict_fail)
            self.assertEqual(strict_fail["input_file_count"], 1)
            self.assertNotIn("input_hashes", strict_fail)

            # Without p_missing, DUT internal undriven `dead_out` does NOT trigger strict_probes failure
            sv_clean = tmp / "r2_clean.sv"
            sv_clean.write_text(
                "module sub_r2c(input logic clk, input logic rst, output logic o, output logic dead_out);\n"
                "  logic [3:0] c;\n"
                "  always_ff @(posedge clk) if (rst) c <= 4'd0; else c <= c + 4'd1;\n"
                "  assign o = c[3];\n"
                "endmodule\n"
                "module fv_r2c(input logic clk, input logic rst);\n"
                "  logic o, dead_w;\n"
                "  wire [3:0] p_q;\n"
                "  wire [3:0] p_hold;\n"
                "  sub_r2c dut(.clk(clk), .rst(rst), .o(o), .dead_out(dead_w));\n"
                "  reg f_pv = 1'b0;\n"
                "  always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                "  assign p_hold = (p_q >= 4'd4) ? 4'd1 : 4'd0;\n"
                "  always @(posedge clk) if (f_pv && !rst) a_lt6: assert (p_q < 4'd6);\n"
                "  always @(posedge clk) c_o: cover (o || (p_hold != 4'd0));\n"
                "endmodule\n",
                encoding="utf-8",
            )
            # Clear dedup cache so first run emits full generated_sby
            server._SEEN_SBY_SHAS.clear()
            r1 = fv_run_sby(
                files=[str(sv_clean)], top="fv_r2c", mode="bmc", depth=12, engine="smtbmc boolector",
                probes={"p_q": "dut.c"}, strict_probes=True, keep_traces=True,
            )
            self.assertEqual(r1["status"], "FAIL", r1)
            self.assertIsInstance(r1["cex_step"], int)
            self.assertGreaterEqual(r1["cex_step"], 6)
            self.assertTrue(r1["log_file"] and Path(r1["log_file"]).exists())
            self.assertIn("vcd off", r1["generated_sby"])
            self.assertTrue(r1.get("generated_sby_sha"))
            self.assertEqual(len(r1["trace_files"]), 1)
            vcd_p = Path(r1["trace_files"][0])
            vcd_head = vcd_p.read_text(encoding="utf-8", errors="replace")[:300]
            self.assertIn("$version Yosys", vcd_head)
            self.assertIn("$timescale 1ns $end", vcd_head)
            self.assertLess(vcd_head.index("$timescale 1ns $end"), vcd_head.index("$scope"))
            # Idempotent: calling _ensure_vcd_timescale again must not duplicate $timescale
            self.assertFalse(sby_engine._ensure_vcd_timescale(vcd_p))
            if shutil.which("vcd2wlf"):
                import subprocess

                wlf_p = tmp / "check_fast_vcd.wlf"
                conv = subprocess.run(["vcd2wlf", str(vcd_p), str(wlf_p)], capture_output=True, text=True, timeout=30)
                self.assertEqual(conv.returncode, 0, f"vcd2wlf rejected replayed VCD: {conv.stderr}")
                self.assertTrue(wlf_p.is_file() and wlf_p.stat().st_size > 0)
                wlf_p.unlink(missing_ok=True)

            # Second identical run deduplicates generated_sby
            r2 = fv_run_sby(
                files=[str(sv_clean)], top="fv_r2c", mode="bmc", depth=12, engine="smtbmc boolector",
                probes={"p_q": "dut.c"}, strict_probes=True, keep_traces=True,
            )
            self.assertEqual(r2["generated_sby_sha"], r1["generated_sby_sha"])
            self.assertIn("unchanged", r2["generated_sby"])
            self.assertLess(len(r2["generated_sby"]), 120)

            # Background job status omits generated_sby by default, includes it when include_sby=True
            job = fv_run_sby(
                files=[str(sv_clean)], top="fv_r2c", mode="bmc", depth=12, engine="smtbmc boolector",
                probes={"p_q": "dut.c"}, keep_traces=False, background=True,
            )
            st_default = fv_job_status(job["job_id"], wait_sec=30)
            self.assertEqual(st_default["state"], "DONE")
            self.assertNotIn("generated_sby", st_default["result"])
            st_with_sby = fv_job_status(job["job_id"], include_sby=True)
            self.assertIn("generated_sby", st_with_sby["result"])

            # CEX table: unchanged_rows_omitted explained in sampling, and common prefix stripped
            cex = fv_inspect_cex(
                vcd_path=r1["trace_files"][0], signals=["p_hold", "f_pv"], changes_only=True,
            )
            self.assertGreater(cex["unchanged_rows_omitted"], 0, cex)
            self.assertIn("unchanged step(s) omitted", cex["sampling"])
            self.assertEqual(cex.get("common_prefix_stripped"), "fv_r2c")
            self.assertEqual(cex["table_markdown"].splitlines()[0], "| step | p_hold | f_pv |")

            # 2. ABC log condensing: merge per-bit $anyseq, drop known aiw2yw traceback, dedup warnings
            noisy_lines = (
                [f"SBY 0:00:01 [t] base: Warning: asynchronous load value missing on cell c{i % 2}" for i in range(6)]
                + [f"SBY 0:00:02 [t] engine_0: aig: Warning: Treating undriven bit top.\\f_in [{b}] like $anyseq" for b in range(32)]
                + [
                    "SBY 0:00:03 [t] engine_0: Traceback (most recent call last):",
                    '  File "/opt/yosys/bin/sby_core.py", line 100, in run',
                    "    aiw2yw(src, dst)",
                    "AssertionError: bad witness",
                    "SBY 0:00:04 [t] DONE (FAIL, rc=1)",
                ]
            )
            condensed = sby_engine.condense_sby_log(
                "\n".join(noisy_lines), max_lines=30, failed=True, suppress_known_aiw2yw=True,
            )
            self.assertEqual(condensed.count("Treating undriven bit"), 1)
            self.assertNotIn("f_in [17]", condensed)
            self.assertNotIn("Traceback (most recent call last)", condensed)
            self.assertIn("aiw2yw traceback omitted", condensed)
            self.assertEqual(condensed.count("asynchronous load value missing on cell c0"), 1)

            # 3. Structured MCP error instead of uncaught exception on invalid args
            mcp_fn = server.mcp._tool_manager._tools["fv_run_sby"].fn
            err_res = asyncio.run(
                mcp_fn(files=[str(sv_clean)], top="fv_r2c", mode="invalid_mode")
            )
            self.assertIsInstance(err_res, dict)
            self.assertFalse(err_res["ok"])
            self.assertEqual(err_res["status"], "ERROR")
            self.assertIn("invalid_mode", err_res["error"])

        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_21_cover_configuration_and_depth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sv_cov = Path(tmp) / "r2_cov.sv"
            sv_cov.write_text(
                "module fv_cov #(parameter int LIMIT = 15) (input logic clk, input logic rst);\n"
                "  logic [3:0] c;\n"
                "  always_ff @(posedge clk) if (rst) c <= 4'd0; else c <= c + 4'd1;\n"
                "  reg f_pv = 1'b0;\n"
                "  always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                "  always @(posedge clk) if (f_pv && !rst) c_hit5: cover (c == 4'd5);\n"
                "  always @(posedge clk) if (f_pv && !rst) a_lim: assert (c <= LIMIT[3:0]);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            bmc_no_cov = fv_run_sby(
                files=[str(sv_cov)], top="fv_cov", mode="bmc", depth=8, engine="smtbmc boolector",
                keep_traces=False,
            )
            self.assertEqual(bmc_no_cov["status"], "PASS", bmc_no_cov)
            self.assertTrue(
                any("No prior `mode='cover'` PASS" in w for w in bmc_no_cov["warnings"]),
                bmc_no_cov["warnings"],
            )

            cov_run = fv_run_sby(
                files=[str(sv_cov)], top="fv_cov", mode="cover", depth=10, engine="smtbmc boolector",
                keep_traces=False,
            )
            self.assertEqual(cov_run["status"], "PASS", cov_run)
            self.assertGreaterEqual(cov_run["max_cover_step"], 5)

            # Same-config BMC with depth <= max_cover_step warns automatically even without required_min_depth
            bmc_shallow = fv_run_sby(
                files=[str(sv_cov)], top="fv_cov", mode="bmc", depth=cov_run["max_cover_step"],
                engine="smtbmc boolector", keep_traces=False,
            )
            self.assertEqual(bmc_shallow["status"], "PASS", bmc_shallow)
            self.assertTrue(
                any("does not exceed the max_cover_step" in w for w in bmc_shallow["warnings"]),
                bmc_shallow["warnings"],
            )

            # Same-config BMC exceeding max_cover_step has no cover warning
            bmc_deep = fv_run_sby(
                files=[str(sv_cov)], top="fv_cov", mode="bmc", depth=cov_run["max_cover_step"] + 2,
                engine="smtbmc boolector", keep_traces=False,
            )
            self.assertEqual(bmc_deep["status"], "PASS", bmc_deep)
            self.assertEqual(bmc_deep["warnings"], [])

            # A scaled run cannot witness another configuration or set its depth threshold.
            bmc_alt_param = fv_run_sby(
                files=[str(sv_cov)], top="fv_cov", mode="bmc", depth=cov_run["max_cover_step"],
                params={"LIMIT": 14}, engine="smtbmc boolector", keep_traces=False,
            )
            self.assertEqual(bmc_alt_param["status"], "PASS", bmc_alt_param)
            self.assertTrue(any("different configuration" in w for w in bmc_alt_param["warnings"]))
            self.assertFalse(any("does not exceed" in w for w in bmc_alt_param["warnings"]))

            # Report still expands full per-file input_hashes from the in-memory registry
            rep = fv_generate_report(
                module_name="fv_cov", run_ids=[cov_run["run_id"], bmc_deep["run_id"]],
                frontend="slang", proof_type="BMC", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertIn("r2_cov.sv", rep["input_hashes"])
            self.assertNotIn("no listed cover PASS", rep["report_markdown"])
            mixed = fv_generate_report(
                module_name="fv_cov", run_ids=[cov_run["run_id"], bmc_alt_param["run_id"], bmc_shallow["run_id"]],
                frontend="slang", proof_type="BMC", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertIn("no listed cover PASS", mixed["report_markdown"])
            self.assertIn("does not reach the matching cover step", mixed["report_markdown"])

    def test_22_cover_full_evidence_isolation_mut_engine_and_bmc_step(self) -> None:
        """Regressions from formal-verifier review (#1-#4):
        1. Full cover list & max_cover_step even when SBY truncates its terminal summary (>5 traces).
        2. evidence_dir isolates traces per run_id so same-named trace0.vcd files never overwrite.
        3. fv_check_mutation(strategy='random') reports engine='abc bmc3', warns on ignored engine,
           and rejects multiclock=True.
        4. max_bmc_step reports completed steps only, with in_progress_bmc_step for interrupted smtbmc."""
        from fpv_mcp import sby_engine

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_r3_"))
        try:
            # --- #1: 10 covers across steps 1..10 (exceeds SBY's ~5-trace summary truncation) ---
            sv_many = tmp / "many_cov.sv"
            cov_lines = "\n".join(
                f"  always @(posedge clk) if (f_pv && !rst) c_step_{k}: cover (c == 4'd{k});"
                for k in range(1, 11)
            )
            sv_many.write_text(
                "module many_cov (input logic clk, input logic rst);\n"
                "  logic [3:0] c;\n"
                "  always_ff @(posedge clk) if (rst) c <= 4'd0; else c <= c + 4'd1;\n"
                "  reg f_pv = 1'b0;\n"
                "  always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                f"{cov_lines}\n"
                "  always @(posedge clk) if (f_pv && !rst) a_ok: assert (c <= 4'd15);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            c1 = fv_run_sby(
                files=[str(sv_many)], top="many_cov", mode="cover", depth=15,
                engine="smtbmc boolector", keep_traces=True,
            )
            self.assertEqual(c1["status"], "PASS", c1)
            self.assertEqual(len(c1["covers_reached"]), 10, c1["covers_reached"])
            self.assertTrue(all(c["src"] for c in c1["covers_reached"]), c1["covers_reached"])
            self.assertGreaterEqual(c1["max_cover_step"], 11)

            # Log-only parsing (remote / live polling without PASS file) must also recover all covers
            fake_trunc_log = "\n".join(
                [
                    f"SBY 0:00:00 [t] engine_0: ## 0:00:00 Reached cover statement in step {k} at top: sub.c_{k}"
                    for k in range(1, 11)
                ]
                + [
                    "SBY 0:00:00 [t] summary: cover trace: t/engine_0/trace0.yw",
                    "SBY 0:00:00 [t] summary:   reached cover statement top.\\sub.c_1 at x.sv:10 step 1",
                    "SBY 0:00:00 [t] summary: and 9 further traces",
                    "SBY 0:00:00 [t] DONE (PASS, rc=0)",
                ]
            )
            parsed_log_only = sby_engine._parse_sby_output(fake_trunc_log)
            self.assertEqual(len(parsed_log_only["covers_reached"]), 10)
            self.assertEqual(parsed_log_only["max_cover_step"], 10)

            # --- #2: evidence_dir isolates trace0.vcd across multiple runs ---
            c2 = fv_run_sby(
                files=[str(sv_many)], top="many_cov", mode="cover", depth=15,
                engine="smtbmc boolector", keep_traces=True,
            )
            self.assertEqual(c2["status"], "PASS")
            ev_dir = tmp / "evidence"
            rep = fv_generate_report(
                module_name="many_cov", run_ids=[c1["run_id"], c2["run_id"]],
                frontend="slang", proof_type="BMC", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
                evidence_dir=str(ev_dir), cleanup_temp_traces=False,
            )
            ev = rep["exported_evidence"]
            r1_dir = ev_dir / c1["run_id"]
            r2_dir = ev_dir / c2["run_id"]
            self.assertTrue((r1_dir / "trace0.vcd").is_file())
            self.assertTrue((r2_dir / "trace0.vcd").is_file())
            self.assertEqual(len(ev["exported_traces"][c1["run_id"]]), len(c1["trace_files"]))
            self.assertEqual(len(ev["exported_traces"][c2["run_id"]]), len(c2["trace_files"]))
            self.assertEqual(
                len(ev["copied_traces"]),
                len(c1["trace_files"]) + len(c2["trace_files"]),
            )

            # --- #3: fv_check_mutation(strategy='random') engine transparency & guards ---
            mut_default = fv_check_mutation(
                files=[SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo",
                strategy="random", target_module="sync_fifo", num_mutations=2, depth=6,
            )
            self.assertTrue(mut_default["ok"], mut_default)
            self.assertEqual(mut_default["engine"], "abc bmc3")
            self.assertFalse(any("ignored" in w for w in mut_default.get("warnings", [])))

            mut_warn = fv_check_mutation(
                files=[SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo",
                strategy="random", target_module="sync_fifo", num_mutations=2, depth=6,
                engine="smtbmc yices",
            )
            self.assertTrue(mut_warn["ok"], mut_warn)
            self.assertEqual(mut_warn["engine"], "abc bmc3")
            self.assertTrue(
                any("abc bmc3" in w and "smtbmc yices" in w for w in mut_warn.get("warnings", [])),
                mut_warn.get("warnings"),
            )
            with self.assertRaises(ValueError):
                fv_check_mutation(
                    files=[SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo",
                    strategy="random", target_module="sync_fifo", num_mutations=2, depth=6,
                    multiclock=True,
                )

            # --- #4: max_bmc_step = completed steps only; in_progress_bmc_step = interrupted step ---
            p_cancel = sby_engine._parse_sby_output(
                "engine_0: ## 0:00:00 Checking assumptions in step 24..\n"
                "engine_0: ## 0:00:00 Checking assertions in step 24..\n"
                "engine_0: ## 0:00:05 Checking assumptions in step 25..\n"
                "engine_0: ## 0:00:05 Checking assertions in step 25..\n"
                "engine_0: ## 0:05:05 waiting for solver (5 minutes)\n"
            )
            self.assertEqual(p_cancel["max_bmc_step"], 24)
            self.assertEqual(p_cancel["in_progress_bmc_step"], 25)

            p_step0 = sby_engine._parse_sby_output(
                "engine_0: ## 0:00:00 Checking assumptions in step 0..\n"
                "engine_0: ## 0:00:00 Checking assertions in step 0..\n"
            )
            self.assertIsNone(p_step0["max_bmc_step"])
            self.assertEqual(p_step0["in_progress_bmc_step"], 0)

            p_pass = sby_engine._parse_sby_output(
                "engine_0: ## 0:00:00 Checking assertions in step 9..\n"
                "engine_0: ## 0:00:00 Status: passed\n"
                "DONE (PASS, rc=0)\n"
            )
            self.assertEqual(p_pass["max_bmc_step"], 9)
            self.assertIsNone(p_pass["in_progress_bmc_step"])

            # Interleaved prove streams: induction Status: failed must NOT mark basecase step 19 completed
            p_interleaved = sby_engine._parse_sby_output(
                "engine_0.basecase: ## 0:00:00 Checking assertions in step 18..\n"
                "engine_0.basecase: ## 0:00:01 Checking assumptions in step 19..\n"
                "engine_0.basecase: ## 0:00:01 Checking assertions in step 19..\n"
                "engine_0.induction: ## 0:00:02 Trying induction in step 19..\n"
                "engine_0.induction: ## 0:00:02 Status: failed\n"
                "DONE (FAIL, rc=2)\n"
            )
            self.assertEqual(p_interleaved["max_bmc_step"], 18)
            self.assertEqual(p_interleaved["in_progress_bmc_step"], 19)
            self.assertTrue(p_interleaved["induction_failed"])

            p_abc = sby_engine._parse_sby_output(
                "engine_0: 26 + : Var = 100. Cla = 200.\n"
                "engine_0: 27 + : Var = 120. Cla = 240.\n"
            )
            self.assertEqual(p_abc["max_bmc_step"], 27)
            self.assertIsNone(p_abc["in_progress_bmc_step"])
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_23_mcp_resources_and_prompts_stdio(self) -> None:
        """MCP server exposes tools, skill resources, and workflow prompts over stdio."""
        import asyncio
        import os
        import sys

        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError:
            self.skipTest("mcp client API not available")

        async def probe() -> tuple[set[str], set[str], str, set[str], str]:
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "fpv_mcp.server"],
                env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            )
            async with stdio_client(params) as (r, w):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    tools = {t.name for t in (await session.list_tools()).tools}
                    resources = {str(res.uri) for res in (await session.list_resources()).resources}
                    skill_res = await session.read_resource("ai4fpv://skill/rtl-fpv-workflow")
                    skill_text = skill_res.contents[0].text
                    prompts = {p.name for p in (await session.list_prompts()).prompts}
                    got = await session.get_prompt(
                        "fpv_verify_rtl", {"files": "rtl/foo.sv", "top": "foo"}
                    )
                    prompt_text = got.messages[0].content.text
                    return tools, resources, skill_text, prompts, prompt_text

        tools, resources, skill_text, prompts, prompt_text = asyncio.run(probe())
        self.assertGreaterEqual(len(tools), 14)
        self.assertIn("fv_run_sby", tools)
        self.assertEqual(
            resources,
            {
                "ai4fpv://skill/rtl-fpv-workflow",
                "ai4fpv://skill/references/property-patterns",
                "ai4fpv://skill/references/solver-escalation",
                "ai4fpv://skill/references/sec-and-bridging",
                "ai4fpv://skill/references/certificate",
                "ai4fpv://skill/references/signoff",
            },
        )
        self.assertIn("Cover before BMC", skill_text)
        self.assertEqual(
            prompts,
            {
                "fpv_verify_rtl",
                "fpv_triage_cex",
                "fpv_run_sec",
                "fpv_prove_with_certificate",
            },
        )
        self.assertIn("`foo`", prompt_text)
        self.assertIn("fv_env_check", prompt_text)

    def test_24_synplify_integration_and_auto_sec(self) -> None:
        """Synplify Pro .prj generation, .srr parsing, graceful missing-tool handling,
        and (when Synplify Pro + built-in SEC primitives are installed) full live E2E."""
        from unittest import mock

        from fpv_mcp import models_catalog, synplify_engine
        from fpv_mcp.server import fv_run_synplify

        # 1. Pure unit tests (always run, even without Synplify Pro installed)
        prj = synplify_engine.build_synplify_prj(
            [SYNC_FIFO],
            "sync_fifo",
            mode="synthesize",
            technology="DEMO_TECH",
            part="DEMO_PART",
            package="PKG1",
            speed_grade="-2",
            defines=["FOO=1"],
            params={"DEPTH": 4},
        )
        self.assertIn("set_option -technology DEMO_TECH", prj)
        self.assertIn('set_option -hdl_define -set "FOO=1"', prj)
        self.assertIn('set_option -hdl_param -set "DEPTH=4"', prj)
        self.assertIn("set_option -disable_io_insertion 1", prj)
        self.assertIn("project -run -bg", prj)

        sample_srr = (
            '@N: CG364 :"foo.sv":2:7:2:15|Synthesizing module foo in library work.\n'
            '@N: CL134 :"foo.sv":30:4:30:12|Found RAM mem, depth=4, width=8\n'
            '@W: CL118 :"foo.sv":17:8:17:9|Latch generated from always block for signal lat_q[7:0]\n'
            '@W: MT529 :"foo.sv":11:4:11:12|Found inferred clock foo|clk which controls 8 sequential elements\n'
            "Resource Usage Report\n"
            "Register bits: 7 of 1000 (0%)\n"
            "LUT4:           13\n"
            "FD1P3IX:        7\n"
            "Mapper successful!\n"
        )
        parsed = synplify_engine.parse_synplify_srr(sample_srr)
        self.assertEqual(parsed["error_count"], 0)
        self.assertEqual(parsed["warning_count"], 2)
        self.assertEqual(parsed["inferred_latch_count"], 1)
        self.assertEqual(len(parsed["inferred_rams"]), 1)
        self.assertEqual(parsed["inferred_clocks"], ["foo|clk"])
        self.assertEqual(parsed["register_bits"], 7)
        self.assertEqual(parsed["resource_usage"], {"LUT4": 13, "FD1P3IX": 7})

        with mock.patch.object(
            synplify_engine,
            "synplify_info",
            return_value={"available": False, "bin": None, "env": "FPV_SYNPLIFY_BIN", "label": "Synplify Pro", "default_device": {}},
        ):
            missing = synplify_engine.run_synplify([SYNC_FIFO], "sync_fifo")
            self.assertFalse(missing["ok"])
            self.assertIn("FPV_SYNPLIFY_BIN", missing["error"])

        # 2. Live E2E when Synplify Pro is configured and installed on this host
        info = models_catalog.synplify_info()
        if not (info["available"] and info.get("default_device", {}).get("technology")):
            return

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_synp_"))
        try:
            # 2a. fv_analyze_design(run_synplify_check=True) catches a real latch via Synplify compile
            lat_sv = tmp / "lat_dut.sv"
            lat_sv.write_text(
                "module lat_dut (input logic clk, input logic en, input logic [3:0] d, output logic [3:0] q);\n"
                "  always_comb if (en) q = d;\n"
                "endmodule\n",
                encoding="utf-8",
            )
            ana = fv_analyze_design(files=[str(lat_sv)], top="lat_dut", run_synplify_check=True)
            self.assertTrue(ana["ok"], ana)
            self.assertTrue(ana["synplify"]["ok"], ana["synplify"])
            self.assertGreaterEqual(ana["synplify"]["inferred_latch_count"], 1, ana["synplify"])
            self.assertTrue(any(h["rule"] == "synplify_inferred_latch" for h in ana["semantic_hazards"]))

            # 2b. fv_run_synplify(mode='synthesize') produces a real .vm netlist + resource counts
            syn = fv_run_synplify(files=[SYNC_FIFO], top="sync_fifo", mode="synthesize", keep_vm=True)
            self.assertTrue(syn["ok"], syn)
            self.assertTrue(syn["vm_path"] and Path(syn["vm_path"]).is_file())
            self.assertGreater(syn["resource_usage"].get("LUT4", 0), 0, syn["resource_usage"])
            self.assertIn("run_id", syn)

            # 2c. One-step auto-synthesized RTL-vs-netlist SEC (omitting synplify_vm_file)
            if models_catalog.builtin_sec_primitive_files():
                sec = fv_run_sec_netlist(rtl_files=[SYNC_FIFO], top_module="sync_fifo")
                self.assertTrue(sec["ok"], sec)
                self.assertEqual(sec["verdict"], "EQUIVALENT")
                self.assertTrue(sec.get("auto_synthesized"))
                self.assertGreater(sec["synplify_summary"]["resource_usage"].get("LUT4", 0), 0)
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_25_evidence_integrity_persistence_mutation_and_report_warnings(self) -> None:
        """USXGMII batch-1 fixes (#1, #2, #3, #7, #9):
        1. Pre/post input hashing flags runs whose input files changed mid-run as INVALID.
        2. Random mutation returns ALL escaped/undecided mutants untruncated (even past #30) + optional details_out.
        3. Optional JSONL registry persistence survives restarts, and fv_generate_report accepts prior_manifests.
        7. fv_generate_report warns on unspecified property_sources and renders `-` for task-level rows.
        9. fv_check_mutation(strategy='random', mutation_ids=[...]) re-runs specific mutant IDs deterministically."""
        import json
        from unittest import mock

        from fpv_mcp import run_registry, server
        from fpv_mcp.run_registry import DEFAULT_REGISTRY, RunRegistry, hash_input_paths

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_b1_"))
        try:
            # --- #1: Mid-run file modification detection ---
            sv_mid = tmp / "mid_edit.sv"
            sv_mid.write_text(
                "module mid_edit (input logic clk, input logic rst, output logic [3:0] q);\n"
                "  always_ff @(posedge clk) if (rst) q <= 0; else q <= q + 4'd1;\n"
                "  reg f_pv = 1'b0; always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                "  always @(posedge clk) if (f_pv && !rst) c_hit: cover (q == 4'd2);\n"
                "  always @(posedge clk) if (f_pv && !rst) a_ok: assert (q <= 4'd15);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            pre_sha = hash_input_paths([sv_mid])[0]["sha"]
            real_run_sby = server.run_sby

            def _edit_mid_run(*args, **kwargs):
                res = real_run_sby(*args, **kwargs)
                # Mutate the source file on disk BEFORE the run returns to server.py
                sv_mid.write_text(sv_mid.read_text(encoding="utf-8") + "// edited mid-run\n", encoding="utf-8")
                return res

            with mock.patch.object(server, "run_sby", side_effect=_edit_mid_run):
                dirty_cov = fv_run_sby(
                    files=[str(sv_mid)], top="mid_edit", mode="cover", depth=6,
                    engine="smtbmc boolector", keep_traces=False,
                )
            post_sha = hash_input_paths([sv_mid])[0]["sha"]
            self.assertNotEqual(pre_sha, post_sha)
            self.assertTrue(dirty_cov.get("inputs_modified_during_run"), dirty_cov)
            self.assertFalse(dirty_cov.get("valid_evidence", True))
            self.assertEqual(dirty_cov["inputs_modified_details"][0]["before_sha"], pre_sha)
            self.assertEqual(dirty_cov["inputs_modified_details"][0]["after_sha"], post_sha)
            self.assertTrue(any("INVALID EVIDENCE" in w for w in dirty_cov["warnings"]), dirty_cov["warnings"])
            # Recorded input_hashes must stay anchored to pre-run snapshot, not post-edit file
            rec_dirty = DEFAULT_REGISTRY.get(dirty_cov["run_id"])
            self.assertEqual(rec_dirty["input_hashes"]["mid_edit.sv"], pre_sha)

            rep_dirty = fv_generate_report(
                module_name="mid_edit", run_ids=[dirty_cov["run_id"]],
                frontend="slang", proof_type="BMC", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertEqual(len(rep_dirty["invalid_runs"]), 1)
            self.assertEqual(rep_dirty["invalid_runs"][0]["run_id"], dirty_cov["run_id"])
            self.assertIn("[INVALID: inputs modified during run]", rep_dirty["report_markdown"])
            self.assertTrue(any("Invalid run" in w for w in rep_dirty["warnings"]), rep_dirty["warnings"])

            # --- #2 & #9: Untruncated escaped_details past #30, details_out, and mutation_ids re-run ---
            sv_mut = tmp / "mut_many.sv"
            sv_mut.write_text(
                "module mut_many (\n"
                "  input logic clk, input logic rst,\n"
                "  input logic [7:0] a, input logic [7:0] b,\n"
                "  output logic [7:0] checked_y,\n"
                "  output logic [7:0] unchk_y\n"
                ");\n"
                "  always_ff @(posedge clk) begin\n"
                "    if (rst) begin checked_y <= 8'd0; unchk_y <= 8'd0; end\n"
                "    else begin\n"
                "      checked_y <= a ^ b;\n"
                "      unchk_y   <= (a + b) ^ (a & b) ^ {a[6:0], b[7]};\n"
                "    end\n"
                "  end\n"
                "  reg f_pv = 1'b0; always @(posedge clk) f_pv <= 1'b1;\n"
                "  always @(*) if (!f_pv) assume (rst);\n"
                "  always @(posedge clk) if (f_pv) assume (!rst);\n"
                "  always @(posedge clk) if (f_pv && !rst && $past(!rst)) a_chk: assert (checked_y == ($past(a) ^ $past(b)));\n"
                "endmodule\n",
                encoding="utf-8",
            )
            det_path = tmp / "mut_details.json"
            mut_full = fv_check_mutation(
                files=[str(sv_mut)], top="mut_many", strategy="random",
                target_module="mut_many", num_mutations=36, seed=1, depth=6,
                details_out=str(det_path),
            )
            self.assertTrue(mut_full["ok"], mut_full)
            self.assertEqual(mut_full["total_listed_mutations"], 36)
            self.assertEqual(mut_full["sampled_mutations"], 36)
            self.assertTrue(mut_full["sample_details_truncated"])
            self.assertEqual(len(mut_full["escaped_details"]), mut_full["escaped"])
            self.assertGreater(mut_full["escaped"], 0)
            # Confirm escapes with id > 30 are preserved untruncated in escaped_details
            high_escapes = [e for e in mut_full["escaped_details"] if e["id"] > 30]
            self.assertTrue(high_escapes, f"Expected at least one escape past #30: {mut_full['escaped_details']}")
            self.assertTrue(all(e["src"] and e["mutation"].startswith("mutate ") for e in mut_full["escaped_details"]))
            self.assertTrue(det_path.is_file())
            det_json = json.loads(det_path.read_text(encoding="utf-8"))
            self.assertEqual(len(det_json["all_details"]), 36)

            # Re-run a single escaped mutant by ID (deterministic with same num_mutations & seed)
            target_id = high_escapes[0]["id"]
            mut_one = fv_check_mutation(
                files=[str(sv_mut)], top="mut_many", strategy="random",
                target_module="mut_many", num_mutations=36, seed=1, depth=6,
                mutation_ids=[target_id],
            )
            self.assertTrue(mut_one["ok"], mut_one)
            self.assertEqual(mut_one["sampled_mutations"], 1)
            self.assertEqual(mut_one["selected_mutation_ids"], [target_id])
            self.assertEqual(mut_one["escaped"], 1)
            self.assertEqual(mut_one["escaped_details"][0]["id"], target_id)
            self.assertEqual(mut_one["escaped_details"][0]["mutation"], high_escapes[0]["mutation"])

            with self.assertRaises(ValueError):
                fv_check_mutation(
                    files=[str(sv_mut)], top="mut_many", strategy="random",
                    target_module="mut_many", num_mutations=10, seed=1, depth=4,
                    mutation_ids=[99],
                )

            # --- #3: Persistent JSONL RunRegistry survives restart + prior_manifests cross-session report ---
            reg_file = tmp / "runs.jsonl"
            reg1 = RunRegistry(persist_path=reg_file)
            r_a = reg1.record(
                "fv_run_sby",
                result={"mode": "cover", "status": "PASS", "max_cover_step": 5, "depth": 10, "engine": "smtbmc", "elapsed_sec": 0.1},
                input_files=[sv_mut],
            )
            reg1.append_warning(r_a["run_id"], "persisted test warning")
            r_b = reg1.record(
                "fv_prove_per_property",
                result={
                    "frontend": "slang",
                    "all_proved": True,
                    "properties": [{"property": "a_chk", "src": "mut_many.sv:18", "verdict": "PROVED", "engine_used": "abc pdr", "elapsed_sec": 0.2}],
                },
                input_files=[sv_mut],
            )
            self.assertTrue(reg_file.is_file())

            # Simulate restart by constructing a fresh RunRegistry pointing to the same file
            reg2 = RunRegistry(persist_path=reg_file)
            self.assertEqual(reg2.list_ids(), [r_a["run_id"], r_b["run_id"]])
            self.assertIn("persisted test warning", reg2.get(r_a["run_id"])["result"]["warnings"])
            r_c = reg2.record("fv_run_sby", result={"mode": "bmc", "status": "PASS"}, input_files=[sv_mut])
            self.assertIn("_0003_", r_c["run_id"], r_c["run_id"])

            # Export manifest from reg1, then combine an exported run_id with a brand-new session via prior_manifests
            ev_old = tmp / "ev_old"
            exported = reg1.export_evidence([r_a["run_id"], r_b["run_id"]], ev_old)
            fresh_reg = RunRegistry()
            r_new = fresh_reg.record(
                "fv_run_sby",
                result={"mode": "bmc", "status": "PASS", "depth": 12, "engine": "smtbmc", "elapsed_sec": 0.2},
                input_files=[sv_mut],
            )
            with mock.patch.object(server, "DEFAULT_REGISTRY", fresh_reg):
                # --- #7: Property provenance unspecified triggers warning; task-level rows render `-` ---
                rep_unspec = fv_generate_report(
                    module_name="mut_many",
                    run_ids=[r_a["run_id"], r_b["run_id"], r_new["run_id"]],
                    prior_manifests=[exported["manifest"]],
                    frontend="slang", proof_type="PDR", bridging_status="None",
                    parameters_used={}, production_extrapolation="n/a", assumptions=[],
                )
                self.assertEqual(rep_unspec["restored_run_ids"], [r_a["run_id"], r_b["run_id"]])
                self.assertEqual(rep_unspec["unspecified_properties"], ["a_chk"])
                self.assertTrue(
                    any("Property provenance unspecified" in w for w in rep_unspec["warnings"]),
                    rep_unspec["warnings"],
                )
                # Task-level sby:cover row shows `-`, not `unspecified`
                self.assertIn("| sby:cover (smtbmc) | `-` |", rep_unspec["report_markdown"])
                self.assertIn("| a_chk | `unspecified` |", rep_unspec["report_markdown"])

                # Supplying property_sources clears the warning
                rep_spec = fv_generate_report(
                    module_name="mut_many",
                    run_ids=[r_a["run_id"], r_b["run_id"], r_new["run_id"]],
                    prior_manifests=[exported["manifest"]],
                    property_sources={"a_chk": "spec:REQ-CHK-01"},
                    frontend="slang", proof_type="PDR", bridging_status="None",
                    parameters_used={}, production_extrapolation="n/a", assumptions=[],
                )
                self.assertEqual(rep_spec["unspecified_properties"], [])
                self.assertEqual(rep_spec["warnings"], [])
                self.assertIn("| a_chk | `spec:REQ-CHK-01` |", rep_spec["report_markdown"])
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_26_abc_bmc3_witness_fix_and_vcd_recovery(self) -> None:
        """ABC bmc3 witness recovery:
        1. Pure-stdlib aiw2yw skips unmapped AIGER inputs cleanly and matches upstream yosys-witness
           bit-for-bit on mapped inputs (including init_only ordering and coalescing).
        2. Live `abc bmc3` on a gclk-only design (where upstream `yosys-witness aiw2yw` crashes with
           AssertionError) returns FAIL with VCD, failing assertion name, and `expectation_met=True`
           for `expect='fail'` (both declarative and via `.sby` file).
        3. Live `abc bmc3` on a design with an internal undriven wire (where SBY's `aigsmt` fails with
           signal mismatch) recovers a verified VCD and failing assertion via `yosys sim`.
        4. Unverified replay (no `$assert` failure or an `$assume` failure) is rejected & VCD deleted,
           while the assertion name + src are still resolved from `design_aiger.ywa` + `design.json`.
        5. Remote SBY script configures WITNESS wrapper and has LF-only line endings."""
        import json
        import subprocess
        import sys
        from unittest import mock

        from fpv_mcp import sby_engine, witness_wrapper
        from fpv_mcp.config import DEFAULT_CONFIG
        from fpv_mcp.runner import RunResult

        tmp = Path(tempfile.mkdtemp(prefix="ai4fpv_test_aiw_"))
        try:
            # --- 1. Unit equivalence with upstream yosys-witness + unmapped-input handling ---
            ywa_mapped = {
                "version": "Yosys Witness Aiger map",
                "latch_count": 2,
                "input_count": 5,
                "clocks": [{"path": ["\\clk"], "offset": 0, "edge": "posedge"}],
                "inputs": [
                    {"path": ["\\a"], "offset": 0, "input": 0},
                    {"path": ["\\a"], "offset": 1, "input": 1},
                ],
                "seqs": [{"path": ["\\s"], "offset": 0, "input": 2}],
                "inits": [
                    {"path": ["\\r"], "offset": 0, "input": 3},
                    {"path": ["\\r"], "offset": 1, "input": 4},
                ],
            }
            aiw_text = "1\nb0\n00\n10110\n01001\n.\n"
            map_f = tmp / "mapped.ywa"
            aiw_f = tmp / "trace.aiw"
            yw_ours = tmp / "ours.yw"
            yw_up = tmp / "up.yw"
            map_f.write_text(json.dumps(ywa_mapped), encoding="utf-8")
            aiw_f.write_text(aiw_text, encoding="utf-8")

            res_ours = witness_wrapper.convert_aiw_to_yw(aiw_f, map_f, yw_ours)
            self.assertEqual((res_ours["steps"], res_ours["missing_inputs"]), (2, []))
            up = subprocess.run(
                [DEFAULT_CONFIG.tool_path("yosys-witness"), "aiw2yw", str(aiw_f), str(map_f), str(yw_up)],
                env=DEFAULT_CONFIG.build_env(),
                capture_output=True,
                text=True,
            )
            self.assertEqual(up.returncode, 0, up.stderr)
            d_ours = json.loads(yw_ours.read_text(encoding="utf-8"))
            d_up = json.loads(yw_up.read_text(encoding="utf-8"))
            for key in ("format", "clocks", "signals", "steps"):
                self.assertEqual(d_ours[key], d_up[key], key)

            # Drop input index 2 from the map: upstream crashes with AssertionError, ours succeeds.
            ywa_gap = {**ywa_mapped, "seqs": []}
            gap_f = tmp / "gap.ywa"
            yw_gap = tmp / "gap.yw"
            gap_f.write_text(json.dumps(ywa_gap), encoding="utf-8")
            up_gap = subprocess.run(
                [DEFAULT_CONFIG.tool_path("yosys-witness"), "aiw2yw", str(aiw_f), str(gap_f), str(yw_gap)],
                env=DEFAULT_CONFIG.build_env(),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(up_gap.returncode, 0)
            self.assertIn("AssertionError", up_gap.stderr + up_gap.stdout)

            res_gap = witness_wrapper.convert_aiw_to_yw(aiw_f, gap_f, yw_gap)
            self.assertEqual((res_gap["steps"], res_gap["missing_inputs"]), (2, [2]))
            d_gap = json.loads(yw_gap.read_text(encoding="utf-8"))
            self.assertEqual(len(d_gap["steps"]), 2)

            # --- 2. Live abc bmc3 on gclk-only design (unmapped -I dummy input) ---
            sv_no_in = tmp / "gclk_only.sv"
            sv_no_in.write_text(
                "module gclk_only(output reg [3:0] cnt);\n"
                "  (* gclk *) wire clk;\n"
                "  initial cnt = 4'd0;\n"
                "  always @(posedge clk) cnt <= cnt + 4'd1;\n"
                "  always @(posedge clk) a_never3: assert (cnt != 4'd3);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            r_no_in = fv_run_sby(
                files=[str(sv_no_in)], top="gclk_only", mode="bmc", depth=8,
                engine="abc bmc3", frontend="yosys_sv", keep_traces=True,
            )
            self.assertEqual(r_no_in["status"], "FAIL", r_no_in)
            self.assertEqual(r_no_in["cex_step"], 3)
            self.assertEqual(len(r_no_in["trace_files"]), 1, r_no_in)
            self.assertTrue(r_no_in["failed_assertions"], r_no_in)
            self.assertTrue(any("a_never3" in a.get("cell", "") for a in r_no_in["failed_assertions"]), r_no_in)
            cex_no_in = fv_inspect_cex(vcd_path=r_no_in["trace_files"][0], signals=["cnt"])
            self.assertTrue(cex_no_in["ok"], cex_no_in)

            # Existing .sby file with `expect fail` also gets the WITNESS fix cleanly
            sby_f = tmp / "gclk_reach.sby"
            sby_f.write_text(
                "[options]\nmode bmc\ndepth 8\nexpect fail\n\n"
                "[engines]\nabc bmc3\n\n"
                "[script]\nread -formal -sv gclk_only.sv\nprep -top gclk_only\n\n"
                "[files]\ngclk_only.sv\n",
                encoding="utf-8",
            )
            r_sby = fv_run_sby(sby_file=str(sby_f), keep_traces=True)
            self.assertEqual((r_sby["status"], r_sby["expectation_met"]), ("FAIL", True), r_sby)
            self.assertEqual(len(r_sby["trace_files"]), 1, r_sby)

            # --- 3. Live abc bmc3 on internal undriven wire (aigsmt signal mismatch -> yosys sim recovery) ---
            sv_undrv = tmp / "undrv_sub.sv"
            sv_undrv.write_text(
                "module sub_u(input logic clk, output logic [3:0] u);\n"
                "  logic [3:0] undrv;\n"
                "  assign u = undrv;\n"
                "endmodule\n"
                "module top_u(input logic clk, input logic rst);\n"
                "  logic [3:0] u;\n"
                "  sub_u u_sub(.clk(clk), .u(u));\n"
                "  logic [3:0] q = 4'd0;\n"
                "  always_ff @(posedge clk) q <= rst ? 4'd0 : u;\n"
                "  always @(posedge clk) if (!rst) a_not_a: assert (q != 4'hA);\n"
                "endmodule\n",
                encoding="utf-8",
            )
            r_undrv = fv_run_sby(
                files=[str(sv_undrv)], top="top_u", mode="bmc", depth=8,
                engine="abc bmc3", frontend="slang", expect="fail", keep_traces=True,
            )
            self.assertEqual((r_undrv["status"], r_undrv["expectation_met"]), ("FAIL", True), r_undrv)
            self.assertEqual(len(r_undrv["trace_files"]), 1, r_undrv)
            self.assertTrue(r_undrv["failed_assertions"], r_undrv)
            self.assertTrue(
                any("a_not_a" in a.get("cell", "") or "check" in a.get("cell", "") for a in r_undrv["failed_assertions"]),
                r_undrv["failed_assertions"],
            )
            self.assertTrue(
                any("recovered and verified the VCD trace" in w for w in r_undrv["warnings"]),
                r_undrv["warnings"],
            )
            cex_undrv = fv_inspect_cex(vcd_path=r_undrv["trace_files"][0], signals=["q", "rst"])
            self.assertTrue(cex_undrv["ok"], cex_undrv)

            # --- 4. Soundness: unverified replay discards VCD & still recovers assertion from .ywa/.json ---
            fake_out = tmp / "fake_out"
            (fake_out / "model").mkdir(parents=True)
            (fake_out / "engine_0").mkdir(parents=True)
            (fake_out / "model" / "design_prep.il").write_text("# dummy\n", encoding="utf-8")
            (fake_out / "engine_0" / "trace_aiw.yw").write_text("{}\n", encoding="utf-8")
            (fake_out / "model" / "design_aiger.ywa").write_text(
                json.dumps({"asserts": [["\\a_ok"], ["\\u_sub", "\\a_target"]]}),
                encoding="utf-8",
            )
            (fake_out / "model" / "design.json").write_text(
                json.dumps(
                    {
                        "modules": [
                            {
                                "name": "top",
                                "attributes": {"top": "00000000000000000000000000000001"},
                                "cell_sorts": [
                                    {"type": "sub_m", "cells": [{"name": "u_sub", "attributes": {}}]}
                                ],
                            },
                            {
                                "name": "sub_m",
                                "attributes": {},
                                "cell_sorts": [
                                    {
                                        "type": "$check",
                                        "cells": [
                                            {"name": "a_target", "attributes": {"src": "sub.sv:42.3-42.30"}}
                                        ],
                                    }
                                ],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            for bad_summary, expected_note in (
                ({"top": "top", "steps": 12, "assertions": []}, "did not trigger an assertion failure"),
                (
                    {
                        "top": "top",
                        "steps": 12,
                        "assertions": [
                            {"step": 5, "type": "$assume", "path": ["\\u_assume"], "src": "t.sv:1"},
                            {"step": 12, "type": "$assert", "path": ["\\u_sub", "\\a_target"], "src": "sub.sv:42"},
                        ],
                    },
                    "violated an assumption",
                ),
            ):
                def _fake_sim(cmd, **kwargs):
                    (fake_out / "engine_0" / "trace.vcd").write_text("$enddefinitions $end\n", encoding="utf-8")
                    (fake_out / "engine_0" / "trace.json").write_text(json.dumps(bad_summary), encoding="utf-8")
                    return RunResult(0, "", "", 0.01, False, list(cmd))

                with mock.patch.object(sby_engine, "run_command", side_effect=_fake_sim):
                    rec_vcd, rec_asserts, rec_notes = sby_engine._recover_abc_cex(
                        fake_out, abc_cex_output=1, abc_cex_frame=12, keep_traces=True
                    )
                self.assertFalse(rec_vcd)
                self.assertFalse((fake_out / "engine_0" / "trace.vcd").exists())
                self.assertTrue(any(expected_note in n for n in rec_notes), rec_notes)
                self.assertEqual(
                    rec_asserts, [{"cell": "u_sub.a_target", "src": "sub.sv:42.3-42.30", "step": 12}]
                )

            p_abc = sby_engine._parse_sby_output(
                'SBY 10:00:00 [t] engine_0: Output 2 of miter "m" was asserted in frame 19.\n'
                "SBY 10:00:01 [t] DONE (ERROR, rc=16)\n"
            )
            self.assertEqual((p_abc["abc_cex_output"], p_abc["abc_cex_frame"]), (2, 19))

            # --- 5. Remote script injects WITNESS wrapper cleanly with LF line endings + CLI summary check ---
            r_script = sby_engine._build_remote_sby_script(fast_vcd=False, top="top_u", keep_traces=True)
            self.assertIn("AI4FPV_REAL_WITNESS", r_script)
            self.assertIn("_aiw_witness.py --verify-sim-summary", r_script)
            self.assertIn("export WITNESS=", r_script)
            self.assertNotIn("\r", r_script)

            good_sj = tmp / "good_sim.json"
            good_sj.write_text(
                json.dumps(
                    {
                        "top": "top_u",
                        "steps": 2,
                        "assertions": [
                            {"step": 2, "type": "$assert", "path": ["\\_witness_", "\\check_4"], "src": "top.sv:11.35"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cli_ok = subprocess.run(
                [sys.executable, str(Path(witness_wrapper.__file__).resolve()), "--verify-sim-summary", str(good_sj)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
            self.assertEqual(
                sby_engine._parse_sby_output(cli_ok.stdout)["failed_assertions"],
                [{"cell": "_witness_.check_4", "src": "top.sv:11.35", "step": 2}],
            )
        finally:
            cleanup_all_retained()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_27_induction_verdict_requires_failure_evidence(self) -> None:
        from fpv_mcp.sby_engine import _parse_sby_output

        launch = (
            'engine_0.induction: starting process "yosys-smtbmc -i --dump-vcd engine_0/trace_induct.vcd '
            '--dump-yw engine_0/trace_induct.yw model.smt2"\n'
        )
        for suffix in (
            "",
            "engine_0.basecase: Status: failed\nDONE (FAIL, rc=2)",
            "engine_0.induction: Temporal induction successful.\nDONE (PASS, rc=0)",
            "engine_0.induction: Status: failed\nengine_1: Property proved\nDONE (PASS, rc=0)",
        ):
            with self.subTest(suffix=suffix):
                self.assertFalse(_parse_sby_output(launch + suffix)["induction_failed"])
        self.assertTrue(_parse_sby_output("Temporal induction failed!\nDONE (UNKNOWN, rc=4)")["induction_failed"])
        summary = "engine_0 (smtbmc yices) returned FAIL for induction"
        self.assertTrue(_parse_sby_output(launch, summary_text=summary)["induction_failed"])

    def test_28_empty_proof_and_failed_cover_remain_visible(self) -> None:
        from unittest.mock import patch

        from fpv_mcp.run_registry import RunRegistry

        reg = RunRegistry()
        with patch("fpv_mcp.server.DEFAULT_REGISTRY", reg):
            empty = fv_prove_per_property(files=[SYNC_FIFO], top="sync_fifo", fallback_engines=[])
            self.assertFalse(empty["ok"])
            self.assertFalse(empty["all_proved"])
            failed = reg.record(
                "fv_run_sby", result={"mode": "cover", "status": "FAIL", "max_cover_step": 12},
                input_files=[SYNC_FIFO],
            )
            report = fv_generate_report(
                module_name="sync_fifo", run_ids=[empty["run_id"], failed["run_id"]],
                frontend="slang", proof_type="PDR", bridging_status="None",
                parameters_used={}, production_extrapolation="n/a", assumptions=[],
            )
            self.assertIn("NO_ACTIVE_ASSERTIONS", report["report_markdown"])
            self.assertIn("Max Cover Step**: N/A", report["report_markdown"])
            self.assertEqual(report["omitted_run_ids"], [])

    def test_29_fwft_wait_mutation_and_target_attribution(self) -> None:
        """The demo and the published FWFT tracker must reject corruption between pops."""
        doc = (REPO_ROOT / "skills" / "rtl-fpv-workflow" / "references" / "property_patterns.md").read_text(
            encoding="utf-8"
        )
        tracker = doc.split("## 3. FIFO", 1)[1].split("```systemverilog\n", 1)[1].split("```", 1)[0]
        wrapper = Path(FV_SYNC_FIFO).read_text(encoding="utf-8").split("// Symbolic single-item", 1)[0]
        mutation = {
            "file": "sync_fifo.sv",
            "find": "assign rd_data = mem[rd_ptr];",
            "replace": "assign rd_data = !empty && !rd_en ? ~mem[rd_ptr] : mem[rd_ptr];",
        }
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / "fwft.sv"
            harness.write_text(
                wrapper + "localparam int PTR_W = ADDR_W;\n"
                + tracker.replace("localparam int RD_LAT = 2;", "localparam int RD_LAT = 0;")
                + "\nendmodule\n", encoding="utf-8",
            )
            for path in (FV_SYNC_FIFO, str(harness)):
                with self.subTest(harness=path):
                    result = fv_check_mutation(
                        files=[SYNC_FIFO, path], top="fv_sync_fifo", depth=8, engine="abc bmc3",
                        mutations=[dict(mutation, expected_assertion="a_fwft_wait")],
                    )
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(result["unverified_caught"], 0)

        mixed = fv_check_mutation(
            files=[SYNC_FIFO, FV_SYNC_FIFO], top="fv_sync_fifo", depth=8,
            mutations=[mutation, dict(mutation, expected_assertion="a_fwft"), dict(mutation, file="missing.sv")],
        )
        self.assertFalse(mixed["ok"])
        self.assertEqual((mixed["caught"], mixed["unverified_caught"], mixed["total_mutations"]), (1, 1, 3))
        self.assertEqual(
            [r["verdict"] for r in mixed["results"]], ["CAUGHT", "WRONG_ASSERTION_CAUGHT", "FILE_NOT_FOUND"]
        )
        report = fv_generate_report(
            module_name="sync_fifo", run_ids=[mixed["run_id"]], frontend="slang", proof_type="BMC",
            bridging_status="None", parameters_used={}, production_extrapolation="n/a", assumptions=[],
        )
        self.assertTrue(any("expected_assertion" in w for w in report["warnings"]))


if __name__ == "__main__":
    unittest.main()
