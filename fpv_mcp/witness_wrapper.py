#!/usr/bin/env python3
"""Workaround wrapper for upstream `yosys-witness aiw2yw` unmapped-input AssertionError.

Upstream `yosys-witness aiw2yw` records AIGER inputs absent from the `.ywa` signal map in
`missing.add(i)` but omits `continue`, falling through to `values[None] = v` and crashing
in `ywio.WitnessValues.__setitem__` with `AssertionError`.

SymbiYosys honours the `WITNESS` environment variable (`sby_core.py`). When invoked by SBY:
- Any non-`aiw2yw` subcommand (e.g. `wit2yw`) is forwarded unchanged to the real binary.
- `aiw2yw` runs the real `yosys-witness` first; only if it exits non-zero with the known
  `AssertionError` crash does this wrapper fall back to a pure-stdlib `aiw2yw` converter
  that skips unmapped AIGER inputs as upstream intended.

This file has zero third-party dependencies so it runs directly both locally and when
bundled onto a remote Linux SSH testhost.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

_ADDR_RE = re.compile(r"\\\[[0-9]+\]$")


def _sig_sort_key(path: tuple[str, ...], offset: int, width: int, init_only: bool) -> tuple[Any, ...]:
    sort_path = path
    sort_id = -1
    if path and _ADDR_RE.match(path[-1]):
        sort_path = path[:-1]
        sort_id = int(path[-1][2:-1])
    return (init_only, sort_path, sort_id, offset, width)


def _coalesce_signals(
    bit_entries: Sequence[tuple[tuple[str, ...], int, bool]],
) -> list[dict[str, Any]]:
    """Coalesce per-bit entries into contiguous signal slices matching Yosys `ywio.coalesce_signals`."""
    bits: dict[tuple[tuple[str, ...], int], bool] = {}
    for path, offset, init_only in bit_entries:
        bit = (path, offset)
        if init_only:
            bits.setdefault(bit, False)
        else:
            bits[bit] = True

    raw_sigs: list[tuple[tuple[str, ...], int, int, bool]] = []
    active: Optional[list[Any]] = None  # [path, start_offset, next_offset, not_init]
    for (path, offset), not_init in sorted(bits.items()):
        if active is not None and active[0] == path and active[2] == offset and active[3] == not_init:
            active[2] += 1
        else:
            if active is not None:
                raw_sigs.append((active[0], active[1], active[2] - active[1], not active[3]))
            active = [path, offset, offset + 1, not_init]
    if active is not None:
        raw_sigs.append((active[0], active[1], active[2] - active[1], not active[3]))

    raw_sigs.sort(key=lambda s: _sig_sort_key(s[0], s[1], s[2], s[3]))
    return [
        {"path": list(path), "width": width, "offset": offset, "init_only": init_only}
        for path, offset, width, init_only in raw_sigs
    ]


def convert_aiw_to_yw(
    aiw_path: str | Path,
    map_path: str | Path,
    out_path: str | Path,
    *,
    skip_x: bool = False,
    present_only: bool = False,
) -> dict[str, Any]:
    """Pure-stdlib `aiw2yw` matching Yosys `yosys-witness aiw2yw` with the missing `continue` fixed."""
    aiw_p = Path(aiw_path)
    map_p = Path(map_path)
    out_p = Path(out_path)

    with map_p.open("r", encoding="utf-8") as mf:
        data = json.load(mf)
    version = data.get("version") if isinstance(data, dict) else None
    if version != "Yosys Witness Aiger map":
        raise ValueError(f"{map_p}: unexpected file format version {version!r}")

    input_count = int(data["input_count"])
    clocks = list(data.get("clocks") or [])
    init_inputs = {int(item["input"]) for item in data.get("inits") or []}

    id_to_bit: dict[int, tuple[tuple[str, ...], int]] = {}
    bit_to_id: dict[tuple[tuple[str, ...], int], int] = {}
    for entry in (
        list(data.get("inputs") or [])
        + list(data.get("seqs") or [])
        + list(data.get("inits") or [])
    ):
        bit = (tuple(entry["path"]), int(entry["offset"]))
        idx = int(entry["input"])
        id_to_bit[idx] = bit
        bit_to_id[bit] = idx

    skip = "x?" if skip_x else "?"
    missing: set[int] = set()
    seen: set[int] = set()
    steps_vals: list[dict[tuple[tuple[str, ...], int], str]] = []
    incomplete = False

    with aiw_p.open("r", encoding="utf-8", errors="replace") as af:
        header_lines = list(itertools.islice(af, 0, 2))
        if len(header_lines) == 2 and header_lines[1] and header_lines[1][0] in ".bj":
            status = header_lines[0].strip()
            if header_lines[1][0] == "j":
                raise ValueError(f"{aiw_p}: justice property in AIGER witness not yet supported")
            if status == "0":
                raise ValueError(f"{aiw_p}: file contains no trace, the AIGER status is unsat")
            if status == "2":
                raise ValueError(f"{aiw_p}: file contains no trace, the AIGER status is sat")
            if status != "1":
                raise ValueError(f"{aiw_p}: unexpected data in AIGER witness file")
            lines = af
        else:
            lines = itertools.chain(header_lines, af)

        ffline = next(lines, None)
        if ffline is None:
            raise ValueError(f"{aiw_p}: unexpected end of file")
        ffline = ffline.strip()
        if not re.fullmatch(r"[01x]*", ffline):
            raise ValueError(f"{aiw_p}: unexpected data in AIGER witness file")
        if not re.fullmatch(r"0*", ffline):
            raise ValueError(f"{aiw_p}: non-default initial state not supported")

        t = -1
        while True:
            inline = next(lines, None)
            if inline is None:
                incomplete = True
                break
            inline = inline.strip()
            if inline in (".", "# DONE"):
                break
            if inline.startswith("#"):
                continue

            t += 1
            if not re.fullmatch(r"[01x]*", inline):
                raise ValueError(f"{aiw_p}: unexpected data in AIGER witness file")
            if len(inline) != input_count:
                raise ValueError(
                    f"{aiw_p}: {map_p}: number of inputs does not match, "
                    f"{len(inline)} in witness, {input_count} in map file"
                )

            values: dict[tuple[tuple[str, ...], int], str] = {}
            for i, v in enumerate(inline):
                if v in skip or (t > 0 and i in init_inputs):
                    continue
                bit = id_to_bit.get(i)
                if bit is None:
                    missing.add(i)
                    continue
                if present_only:
                    seen.add(i)
                values[bit] = v
            steps_vals.append(values)

    sig_entries = [
        (path, offset, idx in init_inputs)
        for (path, offset), idx in bit_to_id.items()
        if (not present_only or idx in seen)
    ]
    signals = _coalesce_signals(sig_entries)

    out_bit_to_id: dict[tuple[tuple[str, ...], int], int] = {}
    next_id = 0
    for sig in signals:
        spath = tuple(sig["path"])
        off = int(sig["offset"])
        for b_off in range(off, off + int(sig["width"])):
            out_bit_to_id[(spath, b_off)] = next_id
            next_id += 1

    steps: list[dict[str, str]] = []
    for values in steps_vals:
        max_id = max((out_bit_to_id[bit] for bit in values), default=-1)
        vec = ["?"] * (max_id + 1)
        for bit, bit_val in values.items():
            vec[max_id - out_bit_to_id[bit]] = "?" if (skip_x and bit_val == "x") else bit_val
        steps.append({"bits": "".join(vec)})

    payload = {
        "format": "Yosys Witness Trace",
        "generator": "yosys-witness aiw2yw",
        "clocks": clocks,
        "signals": signals,
        "steps": steps,
    }
    with out_p.open("w", encoding="utf-8", newline="\n") as of:
        json.dump(payload, of, indent=2)
        of.write("\n")

    return {
        "steps": len(steps),
        "missing_inputs": sorted(missing),
        "incomplete": incomplete,
    }


def _parse_aiw2yw_args(args: Sequence[str]) -> Optional[tuple[str, str, str, bool, bool]]:
    skip_x = False
    present_only = False
    positional: list[str] = []
    for a in args:
        if a == "--skip-x":
            skip_x = True
        elif a == "--present-only":
            present_only = True
        elif a.startswith("-"):
            return None
        else:
            positional.append(a)
    if len(positional) != 3:
        return None
    return positional[0], positional[1], positional[2], skip_x, present_only


def verify_sim_summary(
    summary_path: str | Path,
    *,
    fallback_step: Optional[int] = None,
) -> tuple[bool, list[dict[str, Any]], Optional[str]]:
    """
    Validate a `yosys sim -hdlname -summary` JSON file.

    Returns `(ok, failed_assertions, rejection_reason)`. A trace is accepted ONLY if at least
    one `$assert` failed AND no `$assume` failed at or before the earliest `$assert` step.
    """
    try:
        summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, [], f"could not parse yosys sim summary JSON ({exc})"

    assertions = summary.get("assertions") or []
    failed_a = [a for a in assertions if isinstance(a, dict) and a.get("type") == "$assert"]
    failed_u = [a for a in assertions if isinstance(a, dict) and a.get("type") == "$assume"]
    if not failed_a:
        return (
            False,
            [],
            "Witness fallback replay via yosys sim did not trigger an assertion failure "
            "(an unmapped internal free variable may have been dropped); unverified VCD discarded.",
        )

    step_vals = [int(a["step"]) for a in failed_a if isinstance(a.get("step"), int)]
    first_a_step = min(step_vals) if step_vals else (fallback_step if fallback_step is not None else 0)
    bad_assume = any(
        isinstance(u.get("step"), int) and int(u["step"]) <= first_a_step
        for u in failed_u
    )
    if bad_assume:
        return (
            False,
            [],
            "Witness fallback replay via yosys sim violated an assumption at or before "
            "the assertion step; unverified VCD discarded.",
        )

    top_name = str(summary.get("top") or "")
    out: list[dict[str, Any]] = []
    for a in failed_a:
        raw_path = a.get("path", [])
        if isinstance(raw_path, list):
            cell = ".".join(str(x).lstrip("\\") for x in raw_path)
        else:
            cell = str(raw_path).lstrip("\\")
        entry: dict[str, Any] = {
            "cell": cell,
            "src": str(a.get("src") or ""),
            "step": int(a["step"]) if isinstance(a.get("step"), int) else first_a_step,
        }
        if top_name:
            entry["module"] = top_name
        out.append(entry)
    return True, out, None


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] == "--verify-sim-summary":
        ok, failed_asserts, _ = verify_sim_summary(args[1])
        if ok:
            for a in failed_asserts:
                src = a.get("src") or "unknown"
                sys.stdout.write(
                    f"summary:   failed assertion {a['cell']} at {src} step {a['step']}\n"
                )
            return 0
        return 1

    real_witness = os.environ.get("AI4FPV_REAL_WITNESS") or "yosys-witness"

    if not args or args[0] != "aiw2yw":
        try:
            return subprocess.call([real_witness, *args])
        except FileNotFoundError as exc:
            sys.stderr.write(f"yosys-witness wrapper error: {exc}\n")
            return 127

    parsed = _parse_aiw2yw_args(args[1:])
    real_proc: Optional[subprocess.CompletedProcess[str]] = None
    try:
        real_proc = subprocess.run(
            [real_witness, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        real_proc = None

    if real_proc is not None and real_proc.returncode == 0:
        if real_proc.stdout:
            sys.stdout.write(real_proc.stdout)
        if real_proc.stderr:
            sys.stderr.write(real_proc.stderr)
        return 0

    combined = (
        f"{real_proc.stdout}\n{real_proc.stderr}" if real_proc is not None else "AssertionError"
    )
    if parsed is not None and "AssertionError" in combined:
        in_path, map_path, out_path, skip_x, present_only = parsed
        try:
            res = convert_aiw_to_yw(
                in_path, map_path, out_path, skip_x=skip_x, present_only=present_only
            )
            sys.stdout.write(
                f"Converting AIGER witness trace {in_path!r} to Yosys witness trace {out_path!r}...\n"
                f"Using Yosys witness AIGER map file {map_path!r}\n"
            )
            if res["incomplete"]:
                sys.stdout.write(f"Warning: {in_path}: file may be incomplete\n")
            if res["missing_inputs"]:
                ids = " ".join(str(x) for x in res["missing_inputs"])
                sys.stdout.write(
                    "The following AIGER inputs belong to unknown signals:\n"
                    f"  {ids}\n"
                )
            sys.stdout.write(f"Converted {res['steps']} time steps.\n")
            return 0
        except Exception as exc:
            sys.stderr.write(f"[ai4fpv aiw2yw fallback failed: {exc}]\n")

    if real_proc is not None:
        if real_proc.stdout:
            sys.stdout.write(real_proc.stdout)
        if real_proc.stderr:
            sys.stderr.write(real_proc.stderr)
        return real_proc.returncode
    sys.stderr.write(f"Could not execute {real_witness!r}\n")
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
