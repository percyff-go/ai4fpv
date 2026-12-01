// Functionally equivalent refactored sync_fifo using (ADDR_W+1)-bit wrap pointers instead of cnt_q.
module sync_fifo #(
    parameter int DATA_W = 8,
    parameter int DEPTH  = 4
) (
    input  logic              clk,
    input  logic              rst_n,
    input  logic              wr_en,
    input  logic [DATA_W-1:0] wr_data,
    input  logic              rd_en,
    output logic [DATA_W-1:0] rd_data,
    output logic              full,
    output logic              empty,
    output logic [$clog2(DEPTH):0] count
);
    localparam int ADDR_W = $clog2(DEPTH);

    logic [DATA_W-1:0] mem [0:DEPTH-1];
    logic [ADDR_W:0]   wr_ptr_ext;
    logic [ADDR_W:0]   rd_ptr_ext;

    wire do_wr = wr_en && !full;
    wire do_rd = rd_en && !empty;

    assign count   = wr_ptr_ext - rd_ptr_ext;
    assign full    = (wr_ptr_ext[ADDR_W] != rd_ptr_ext[ADDR_W]) &&
                     (wr_ptr_ext[ADDR_W-1:0] == rd_ptr_ext[ADDR_W-1:0]);
    assign empty   = (wr_ptr_ext == rd_ptr_ext);
    assign rd_data = mem[rd_ptr_ext[ADDR_W-1:0]];

    always_ff @(posedge clk) begin
        if (!rst_n) begin
            wr_ptr_ext <= '0;
            rd_ptr_ext <= '0;
        end else begin
            if (do_wr) begin
                mem[wr_ptr_ext[ADDR_W-1:0]] <= wr_data;
                wr_ptr_ext                  <= wr_ptr_ext + 1'b1;
            end
            if (do_rd) begin
                rd_ptr_ext <= rd_ptr_ext + 1'b1;
            end
        end
    end
endmodule
