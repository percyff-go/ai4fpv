// Formal harness for sync_fifo: safety, reachability and FWFT data integrity.
module fv_sync_fifo #(
    parameter int DATA_W = 8,
    parameter int DEPTH  = 4
) (
    input logic              clk,
    input logic              rst_n,
    input logic              wr_en,
    input logic [DATA_W-1:0] wr_data,
    input logic              rd_en,
    input logic              f_capture_en
);
    localparam int ADDR_W = $clog2(DEPTH);

    logic [DATA_W-1:0] rd_data;
    logic              full;
    logic              empty;
    logic [ADDR_W:0]   count;

    sync_fifo #(
        .DATA_W(DATA_W),
        .DEPTH (DEPTH)
    ) u_dut (
        .clk    (clk),
        .rst_n  (rst_n),
        .wr_en  (wr_en),
        .wr_data(wr_data),
        .rd_en  (rd_en),
        .rd_data(rd_data),
        .full   (full),
        .empty  (empty),
        .count  (count)
    );

    // Force reset on step 0
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;
    always @(*) if (!f_past_valid) assume (!rst_n);

    // Symbolic single-item order/data-integrity tracker (portable across slang & native Yosys)
    logic [DATA_W-1:0] f_tracked_data;
    logic [ADDR_W:0]   f_count;
    logic [ADDR_W:0]   f_addr;
    logic              f_tracked;

    wire f_push = wr_en && !full;
    wire f_pop  = rd_en && !empty;
    wire f_wait = f_tracked && (f_addr == '0) && !empty && !rd_en;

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
                f_addr         <= f_count - f_pop;
            end else if (f_tracked && f_pop) begin
                if (f_addr == '0) begin
                    f_tracked <= 1'b0;
                end else begin
                    f_addr <= f_addr - 1'b1;
                end
            end
        end
    end

    always @(posedge clk) if (rst_n) begin
        a_count_bounds: assert (count <= DEPTH[ADDR_W:0]);
        a_count_match:  assert (count == f_count);
        a_full_def:     assert (full  == (count == DEPTH[ADDR_W:0]));
        a_empty_def:    assert (empty == (count == '0));
        a_not_both:     assert (!(full && empty));
        a_data_order:   assert (!(f_tracked && (f_addr == '0) && f_pop) || (rd_data == f_tracked_data));
        a_fwft_wait:    assert (!f_wait || rd_data == f_tracked_data);

        c_reach_full:   cover (full);
        c_tracked_pop:  cover (f_tracked && (f_addr == '0) && f_pop);
        c_tracked_wait: cover (f_wait);
        c_wrap_empty:   cover (f_past_valid && $past(full) && !full);
    end
endmodule
