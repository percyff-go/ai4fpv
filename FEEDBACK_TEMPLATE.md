# AI4FPV Feedback

One entry per problem. Short is fine; the four headings are what matter. Mark anything you inferred but did not check as **unverified** — a wrong guess about the cause costs more than no guess.

## Environment

- AI4FPV version (`python -m fpv_mcp.server --version`):
- Agent and version (Claude Code / Copilot CLI / ...):
- OSS CAD Suite build (from `fv_env_check`: `yosys_version`, `sby_version`, `slang_plugin_available`):
- Design size, if relevant (`total_ff_bits` from `fv_analyze_design`):

## Summary

| # | Problem | Tool or skill section | Impact (high / medium / low) |
|---|---|---|---|
| 1 | | | |

## Problem 1: <title>

- **What I did:** the tool call and its arguments, or the skill step being followed.
- **What I saw:** status, error text, timing. Quote it rather than paraphrasing.
- **Impact:** what it cost — a wrong conclusion, lost time, a workaround you had to build.
- **Suggestion:** optional.
- **Cause, if you have a guess:** say whether it is verified.

Attach when available: `generated_sby` or `generated_ys` from the call, the `log_file` path it returned, and the smallest design that shows the problem.

This goes into a public issue tracker: reduce the design to a small example that shows the problem and leave out anything confidential.

## Not used, so no opinion

List the tools or skill sections you did not use, so silence is not read as "works fine".
