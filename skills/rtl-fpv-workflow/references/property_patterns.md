# Reusable SystemVerilog Formal Property Patterns

All patterns below work cleanly with both `slang` and Yosys native SV frontends (`-DFORMAL`).

## 1. Reset & `$past` Guard

Always guard `$past()` on cycle 0, and force clean reset at cycle 0:

```systemverilog
reg f_past_valid = 1'b0;
always @(posedge clk) f_past_valid <= 1'b1;

// Active-low reset at step 0
always @(*) if (!f_past_valid) assume (!rst_n);
```

## 2. Ready/Valid Handshake Protocol (AXI-Stream / Avalon / Internal Pipe)

```systemverilog
// Master stability: once valid is asserted without ready, valid and payload must hold
always @(posedge clk) if (f_past_valid && rst_n && $past(rst_n)) begin
    if ($past(m_valid && !m_ready)) begin
        a_m_valid_hold: assert (m_valid);
        a_m_data_hold:  assert ($stable(m_data));
    end
end

// Non-vacuity cover: exercise both backpressure and transfer
always @(posedge clk) if (rst_n) begin
    c_backpressure: cover (m_valid && !m_ready);
    c_transfer:     cover (m_valid &&  m_ready);
end
```

## 3. FIFO Data Integrity Without Full Shadow Array (Symbolic Single-Item Tracker)

Instead of duplicating a full FIFO memory in the harness (which doubles FFs!), track ONE symbolic item chosen on an arbitrary cycle.

For first-word fall-through (FWFT), the head must be visible whenever the FIFO is nonempty, **including cycles without a pop**. Test this separately: invert `rd_data` only when `!empty && !rd_en` in a temporary copy. A pop-only assertion will miss it. If a zero-latency interface guarantees data only during a read, omit the FWFT wait check and its cover.

> **Slang Portability Warning**: Yosys's `(* anyconst *)` attribute on an undriven internal wire is NOT a standard SystemVerilog attribute and can be ignored by `read_slang` (leaving it as a per-cycle free variable!). For portable proofs across `slang`, native Yosys, and commercial FPV tools, use a free top-level `input logic f_capture_en` and latch `wr_data` into `f_tracked_data` (or declare a top-level `input` constrained by `assume ($stable(f_const))`):

```systemverilog
// Harness top port: input logic f_capture_en;
logic [DATA_W-1:0] f_tracked_data;
logic [PTR_W:0]    f_addr;
logic              f_tracked;

// Count occupancy in harness
logic [PTR_W:0] f_count;
wire f_push = wr_en && !full;
wire f_pop  = rd_en && !empty;

always @(posedge clk) begin
    if (!rst_n) begin
        f_count        <= '0;
        f_tracked      <= 1'b0;
        f_addr         <= '0;
        f_tracked_data <= '0;
    end else begin
        f_count <= f_count + f_push - f_pop;

        if (!f_tracked && f_push && f_capture_en) begin
            f_tracked      <= 1'b1;
            f_tracked_data <= wr_data;
            f_addr         <= f_count - f_pop; // position in queue after this cycle
        end else if (f_tracked && f_pop) begin
            if (f_addr == 0) begin
                f_tracked <= 1'b0;
            end else begin
                f_addr <= f_addr - 1'b1;
            end
        end
    end
end

// Parameterized read-latency output checker (`RD_LAT` cycles after `f_pop`):
//   - RD_LAT == 0: FWFT (compare both while waiting and on the pop cycle)
//   - RD_LAT == 1: 1-cycle registered read
//   - RD_LAT == 2: 2-cycle registered read (memory output register enabled)
// Take RD_LAT from the FIFO you instantiate; a wrong value shows up as a false data mismatch.
localparam int RD_LAT = 2;

wire               f_pop_hit = f_tracked && (f_addr == 0) && f_pop;
logic              f_expect_valid;
logic [DATA_W-1:0] f_expect_data;

generate
    if (RD_LAT == 0) begin : g_rd_lat0
        assign f_expect_valid = f_pop_hit;
        assign f_expect_data  = f_tracked_data;
        wire f_wait = f_tracked && (f_addr == 0) && !empty && !rd_en;
        always @(posedge clk) if (rst_n) begin
            a_fwft_wait:    assert (!f_wait || rd_data == f_tracked_data);
            c_tracked_wait: cover (f_wait);
        end
    end else begin : g_rd_latn
        logic              f_v_pipe [0:RD_LAT-1];
        logic [DATA_W-1:0] f_d_pipe [0:RD_LAT-1];
        integer i;
        always @(posedge clk) begin
            if (!rst_n) begin
                for (i = 0; i < RD_LAT; i = i + 1) begin
                    f_v_pipe[i] <= 1'b0;
                    f_d_pipe[i] <= '0;
                end
            end else begin
                f_v_pipe[0] <= f_pop_hit;
                f_d_pipe[0] <= f_tracked_data;
                for (i = 1; i < RD_LAT; i = i + 1) begin
                    f_v_pipe[i] <= f_v_pipe[i-1];
                    f_d_pipe[i] <= f_d_pipe[i-1];
                end
            end
        end
        assign f_expect_valid = f_v_pipe[RD_LAT-1];
        assign f_expect_data  = f_d_pipe[RD_LAT-1];
    end
endgenerate

always @(posedge clk) if (rst_n) begin
    a_fifo_order_integrity:
        assert (!f_expect_valid || (rd_data == f_expect_data));

    // Helper invariants for synchronous single-clock FIFOs (omit full/empty exact
    // equality for dual-clock FIFOs with multi-FF pointer synchronization latency):
    a_no_overflow:  assert (f_count <= DEPTH);
    a_full_equiv:   assert (full  == (f_count == DEPTH));
    a_empty_equiv:  assert (empty == (f_count == 0));
    a_tracked_in_q: assert (!f_tracked || (f_addr < f_count));
    // Non-vacuity cover:
    c_tracked_pop:  cover (f_expect_valid);
end
```

## 4. Non-Intrusive Internal Signal Observation (`probes` / `cutpoints`)

Never add `` `ifdef FORMAL `` output ports to RTL! Declare an undriven wire in `fv_top.sv`:

```systemverilog
wire [3:0] p_dut_state; // bound externally via fv_run_sby probes={"p_dut_state": "u_dut.state_q"}
```

And pass `probes={"p_dut_state": "u_dut.state_q"}` to `fv_run_sby` or `fv_prove_per_property`.
For signals inside flattened memories/arrays, use `post_mem_probes` so the binding runs after `memory_map`.

Rules for probe wires:
- **Every declared probe wire must be bound in every run.** An unbound probe is an undriven wire, and formal treats it as a free input that can change every cycle — an assertion reading it can fail falsely or pass vacuously. `fv_run_sby` fails the run by default (`strict_probes=True`) whenever a top-level harness wire is unbound; declare intentional free inputs as `input` ports or `$anyseq` (or pass `strict_probes=False` if needed).
- No `(* keep *)` is needed: the tool marks the wires named in `probes` / `post_mem_probes` as `keep` before `prep`, so a probe that no assertion reads yet is not optimised away.
- The right-hand side is a whole flattened signal name (`u_dut.state_q`). A bit or part select (`u_dut.cnt[3]`) is not supported there — bind the whole vector and select the bit in the harness.
- If the internal signal itself was optimised away (nothing in the cone of the checked properties uses it), the bind fails with "Failed to parse set rhs expression"; probe a signal that is actually used.

## 5. System-Level Deadlock (No Progress While Work Is Pending)

The module-level patterns above cannot express "the whole system stops making progress". Model deadlock as a bounded safety property: *the DUT holds accepted work, the environment is not the one blocking, and yet no handshake completes for `STALL_N` consecutive cycles.*

The block below is exercised by `tests/test_fpv_mcp.py` (`test_15`) exactly as written, on a two-stage valid/ready pipeline: it passes on the correct design and fails `a_no_deadlock` on a version that jams. It expects `clk`, `rst_n` and one input (`s_*`) and one output (`m_*`) valid/ready interface in scope; extend `f_in` / `f_out` / `f_env_blocking` when the DUT has more interfaces.

```systemverilog
// BEGIN deadlock-template
localparam int STALL_N = 8; // MUST exceed the longest legal internal wait (see below)
localparam int OUT_W   = 4; // wide enough to count every item the DUT can hold

wire f_in  = s_valid && s_ready;   // work accepted by the DUT
wire f_out = m_valid && m_ready;   // work completed by the DUT
wire f_progress = f_in || f_out;   // OR in every other handshake that moves work along

// Work the DUT still owes. Harness-side accounting only: never read it from DUT state,
// which may itself be what is stuck.
logic [OUT_W-1:0] f_outstanding;
always @(posedge clk) begin
    if (!rst_n) f_outstanding <= '0;
    else        f_outstanding <= f_outstanding + OUT_W'(f_in) - OUT_W'(f_out);
end

// The environment is the one holding things up: the DUT offers a result and it is refused.
// Such cycles must not count against the DUT.
wire f_env_blocking = m_valid && !m_ready;

logic [$clog2(STALL_N + 2)-1:0] f_stall;
logic                           f_was_pending;
always @(posedge clk) begin
    if (!rst_n) begin
        f_stall       <= '0;
        f_was_pending <= 1'b0;
    end else begin
        if (f_progress || f_outstanding == '0 || f_env_blocking) f_stall <= '0;
        else if (f_stall <= STALL_N)                             f_stall <= f_stall + 1'b1;
        if (f_outstanding != '0) f_was_pending <= 1'b1;
    end
end

always @(posedge clk) if (rst_n) begin
    a_no_deadlock:       assert (f_stall <= STALL_N);
    // The accounting itself must stay sound, or a_no_deadlock means nothing:
    a_acct_no_underflow: assert (!(f_out && f_outstanding == '0));
    a_acct_no_overflow:  assert (!(f_in && !f_out && f_outstanding == '1));
    // Non-vacuity: work does become pending, and pending work does drain
    c_pending:           cover  (f_outstanding != '0);
    c_drained:           cover  (f_was_pending && f_outstanding == '0);
end
// END deadlock-template
```

Notes on the environment:
- Because `f_env_blocking` resets the counter, an environment that refuses results forever cannot make this assertion fail, so no fairness assumption is needed for the interface shown.
- If the environment owes the DUT something that is **not** visible as `m_valid && !m_ready` (a response on another interface, a grant, a credit return), either add that condition to `f_env_blocking`, or bound it: count the cycles a request has gone unanswered in the harness and `assume` the count stays below a limit that the real neighbouring block guarantees. An unbounded, invisible obligation makes every design "deadlock".
- `a_acct_no_overflow` fires if `OUT_W` is too small for the DUT's capacity; widen `OUT_W` rather than removing the check.

Choosing `STALL_N`:
- It must be **larger than every legal internal wait**: pipeline depth, CDC synchroniser latency, FIFO read latency, any internal retry or back-off timer. Too small gives false deadlocks; a trace where `f_stall` would have been reset one or two cycles after the limit is the tell-tale.
- The counterexample needs `STALL_N` steps beyond the point where the system jams, so keep internal timers and `STALL_N` small through parameters rather than raising BMC depth (see `solver_escalation.md` §4).
- This is a bounded property: PASS at depth D shows only that no jam is entered early enough to be observed within D steps. State that bound in the report. For an unbounded result, prove `a_no_deadlock` with `fv_prove_per_property`.

## 6. Arbiter Safety & Bounded Starvation-Freedom

```systemverilog
// Safety: grant is at most one-hot and only to active requesters
always @(posedge clk) if (rst_n) begin
    a_onehot0:    assert ($onehot0(gnt));
    a_gnt_subset: assert ((gnt & ~req) == '0);
end

// Bounded starvation check (cheaper than liveness, works with PDR!)
// Portable across read_slang & native Yosys: declare `input logic [$clog2(N)-1:0] f_ch`
// on the harness top port and freeze it with `$stable` (do NOT use `(* anyconst *)` under slang!).
always @(posedge clk) if (f_past_valid) begin
    assume ($stable(f_ch));
end
logic [7:0] f_wait_cnt;
always @(posedge clk) begin
    if (!rst_n || !req[f_ch] || gnt[f_ch])
        f_wait_cnt <= '0;
    else if (arb_en)
        f_wait_cnt <= f_wait_cnt + 1'b1;
end
always @(posedge clk) if (rst_n) begin
    a_bounded_fairness: assert (f_wait_cnt <= N);
    c_ch_granted:       cover (req[f_ch] && gnt[f_ch]);
end
```
