"""Check a proposed inductive invariant ("certificate") for one safety assertion with an SMT solver.

The certificate is a text of SMT-LIB `define-fun` commands over the Yosys `write_smt2 -wires` model of
the design: one state predicate (the invariant) and, optionally, ordered step lemmas over three
consecutive states. Nothing in it is trusted. The property counts as proved only when the solver
answers `unsat` to the negation of every obligation below, in this order:

  reset safety k     the property holds k = 0..warmup steps after reset (plain bounded check)
  invariant initiation   the invariant holds `warmup` steps after reset
  target in next frame   invariant in x, x -> y            =>  property in y
  step lemma i           invariant in x, x -> y -> z, lemmas 0..i-1  =>  lemma i
  invariant consecution  invariant in x, x -> y -> z, all lemmas     =>  invariant in y

"target in next frame" is checked before the successor z exists: a state that violates the property
does not need a legal successor, so a lookahead there would hide the violation.
"""

from __future__ import annotations

import hashlib
import re
import time
from pathlib import Path
from typing import Any, Optional, Sequence

from .config import DEFAULT_CONFIG, FPVConfig, to_posix_path
from .runner import cleanup_workdir, create_isolated_workdir, run_command
from .sby_engine import _load_assert_sources, _stage_files_unique
from .yosys_utils import build_probe_and_cutpoint_commands, build_probe_keep_commands, build_read_commands

SOLVERS = {
    # name: (logic, command line after the tool path; the script is read from stdin when None is absent)
    "z3": ("ALL", ["-in"]),
    "bitwuzla": ("QF_AUFBV", []),
}

# The driver negates terms after the certificate has been read. z3 lets a `define-fun` shadow a
# built-in such as `not`, so the driver never uses a built-in there: it uses these two names, which
# are defined before the certificate and cannot be written by one (a certificate name is a plain
# identifier; these contain a space).
_NOT = "|ai4fpv not|"
_TRUE = "|ai4fpv true|"

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# Not the safety mechanism (see _NOT); it only turns an obviously bad name into a clear message.
_RESERVED = frozenset(
    "not and or xor true false ite distinct let forall exists select store concat extract par as "
    "assert push pop exit Bool Int Real Array BitVec bv2int int2bv bv2nat nat2bv div mod abs to_int to_real "
    "is_int repeat zero_extend sign_extend rotate_left rotate_right".split()
)
_MAX_REGISTER_VALUES = 300
_MAX_CONSTANT_REGISTERS = 80
_MAX_OBSERVERS = 80


class CertificateError(ValueError):
    """The certificate or the request is not acceptable; nothing was proved or disproved."""


def _tokens(text: str) -> list[str]:
    """SMT-LIB tokens: parentheses, atoms and |quoted symbols|; comments dropped, strings refused."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
        elif ch == ";":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif ch in "()":
            out.append(ch)
            i += 1
        elif ch == "|":
            j = text.find("|", i + 1)
            if j < 0:
                raise CertificateError("unterminated |quoted symbol| in the certificate")
            out.append(text[i : j + 1])
            i = j + 1
        elif ch == '"':
            # Solvers disagree on how a quote inside a string is escaped, so a string could hide a
            # command from this reader and not from the solver. An invariant has no use for strings.
            raise CertificateError("string literals are not allowed in a certificate")
        else:
            j = i
            while j < n and text[j] not in ' \t\r\n()|";':
                j += 1
            out.append(text[i:j])
            i = j
    return out


def _parse(tokens: Sequence[str]) -> list[Any]:
    """Tokens -> nested lists. Raises on unbalanced parentheses."""
    stack: list[list[Any]] = [[]]
    for tok in tokens:
        if tok == "(":
            stack.append([])
        elif tok == ")":
            if len(stack) == 1:
                raise CertificateError("unbalanced ')' in the certificate")
            done = stack.pop()
            stack[-1].append(done)
        else:
            stack[-1].append(tok)
    if len(stack) != 1:
        raise CertificateError("unbalanced '(' in the certificate")
    return stack[0]


def _render(node: Any) -> str:
    return node if isinstance(node, str) else "(" + " ".join(_render(c) for c in node) + ")"


def _plain(symbol: str) -> str:
    return symbol[1:-1] if len(symbol) >= 2 and symbol[0] == symbol[-1] == "|" else symbol


def model_symbols(model: str) -> set[str]:
    """Every name the model declares or defines (a |quoted| and a plain spelling are the same symbol)."""
    found = re.findall(
        r"^\s*\((?:define-fun|define-fun-rec|declare-fun|declare-const|declare-sort|define-sort|declare-datatype)"
        r"\s+(\|[^|]*\||[^\s()]+)",
        model,
        re.MULTILINE,
    )
    return {_plain(s) for s in found}


def parse_certificate(text: str, top: str, taken: set[str]) -> list[dict[str, Any]]:
    """
    Accept a certificate only if every top-level command is `(define-fun <fresh plain name> ...)`.
    A `define-fun` adds no assertion, so it cannot make an obligation hold by contradiction.
    Returns the definitions in order: name, parameter sorts, result sort.
    """
    state_sort = f"{top}_s"
    forms = _parse(_tokens(text))
    if not forms:
        raise CertificateError("the certificate defines nothing")
    defs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for form in forms:
        if not isinstance(form, list) or not form or form[0] != "define-fun":
            head = _render(form)[:60]
            raise CertificateError(
                f"only `define-fun` commands are allowed in a certificate; found `{head}`. "
                "Assertions, declarations and options would let a certificate prove anything."
            )
        if len(form) != 5 or not isinstance(form[1], str) or not isinstance(form[2], list):
            raise CertificateError(f"malformed define-fun: `{_render(form)[:80]}`")
        name = form[1]
        if not _IDENT.match(name):
            raise CertificateError(f"certificate function name `{name}` must be a plain identifier (letters, digits, _)")
        if name in _RESERVED or name in taken or name in seen:
            raise CertificateError(
                f"certificate function name `{name}` is already used by SMT-LIB, by the model or by the certificate"
            )
        seen.add(name)
        params = []
        for p in form[2]:
            if not isinstance(p, list) or len(p) != 2 or not isinstance(p[0], str):
                raise CertificateError(f"malformed parameter list of `{name}`")
            params.append(_plain(_render(p[1])))
        defs.append({"name": name, "params": params, "sort": _render(form[3]), "state_sort": state_sort,
                     "text": _render(form)})
    return defs


def _model_info(model: str) -> dict[str, Any]:
    modules = re.findall(r"^; yosys-smt2-module (\S+)", model, re.MULTILINE)
    tops = re.findall(r"^; yosys-smt2-topmod (\S+)", model, re.MULTILINE)
    if len(tops) != 1 or modules != tops:
        raise CertificateError(f"expected one flattened module in the SMT model, found modules {modules}, top {tops}")
    asserts = [
        {"index": int(i), "name": name, "src": None}
        for i, name in re.findall(r"^; yosys-smt2-assert (\d+) (\S+)", model, re.MULTILINE)
    ]
    return {
        "top": tops[0],
        "asserts": asserts,
        "registers": [n for n, _w in re.findall(r"^; yosys-smt2-register (\S+) (\d+)", model, re.MULTILINE)],
        "wires": {n for n, _w in re.findall(r"^; yosys-smt2-wire (\S+) (\d+)", model, re.MULTILINE)},
        "memories": [m.split()[0] for m in re.findall(r"^; yosys-smt2-memory (.+)$", model, re.MULTILINE)],
    }


def _norm(name: str) -> str:
    return re.sub(r"[\\/]", "", name)


def _select_property(asserts: list[dict[str, Any]], wanted: str, src_by_name: dict[str, str]) -> dict[str, Any]:
    """`wanted` is an assertion name as fv_prove_per_property prints it, its label, or `file:line`."""
    src_norm = {_norm(k): v for k, v in src_by_name.items()}
    for a in asserts:
        a["src"] = src_norm.get(_norm(a["name"]))
    key = _norm(wanted.strip())
    for pick in (
        lambda a: _norm(a["name"]) == key,
        lambda a: _norm(a["name"]).split(".")[-1] == key,
        lambda a: a["src"] is not None and a["src"] == wanted.strip(),
    ):
        hits = [a for a in asserts if pick(a)]
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise CertificateError(f"`{wanted}` matches {len(hits)} assertions: {[h['name'] for h in hits][:10]}")
    listing = [f"{a['name']} ({a['src']})" if a["src"] else a["name"] for a in asserts[:40]]
    raise CertificateError(f"no assertion `{wanted}` in the model. Assertions: {listing}")


def _q(name: str) -> str:
    """Solver name of a driver state. It contains a space, so no certificate function can have it."""
    return f"|ai4fpv {name}|"


def _state(top: str, display: str, initial: bool = False) -> list[str]:
    name = _q(display)
    lines = [
        f"(declare-fun {name} () |{top}_s|)",
        f"(assert (|{top}_h| {name}))",
        f"(assert (|{top}_u| {name}))",
    ]
    if initial:
        lines += [f"(assert (|{top}_is| {name}))", f"(assert (|{top}_i| {name}))"]
    else:
        lines.append(f"(assert ({_NOT} (|{top}_is| {name})))")
    return lines


def build_obligations(top: str, prop_index: int, invariant: str, lemmas: Sequence[str], warmup: int) -> list[dict[str, Any]]:
    """
    The proof as two scopes of items. `ctx` items are solver commands that stay in force for the rest
    of the scope; a `check` asks whether `expr` can be false (`expect` "unsat") or, for the two
    feasibility checks, whether the scope is satisfiable at all (`expr` None, `expect` "sat").
    """
    prop = f"|{top}_a {prop_index}|"
    base: list[dict[str, Any]] = []
    for k in range(warmup + 2):
        base.append({"ctx": _state(top, f"s{k}", initial=k == 0)})
        if k:
            base.append({"ctx": [f"(assert (|{top}_t| {_q(f's{k - 1}')} {_q(f's{k}')}))"]})
        if k <= warmup:
            base.append({"check": f"reset safety {k}", "kind": "reset_safety", "step": k,
                         "expr": f"({prop} {_q(f's{k}')})", "expect": "unsat", "states": [f"s{i}" for i in range(k + 1)]})
    base.append({"check": "reset window feasibility", "kind": "feasibility", "expr": None, "expect": "sat", "states": []})
    base.append({"check": "invariant initiation", "kind": "initiation", "expr": f"({invariant} {_q(f's{warmup}')})",
                 "expect": "unsat", "states": [f"s{warmup}"]})

    x, y, z = _q("x"), _q("y"), _q("z")
    # No feasibility check in this scope: after "invariant initiation" a state that satisfies the
    # invariant and has a successor is known to exist (s<warmup> of the reset window).
    step: list[dict[str, Any]] = [
        {"ctx": _state(top, "x") + _state(top, "y") + [f"(assert (|{top}_t| {x} {y}))", f"(assert ({invariant} {x}))"]},
        {"check": "target in next frame", "kind": "target", "expr": f"({prop} {y})", "expect": "unsat", "states": ["x", "y"]},
        {"ctx": _state(top, "z") + [f"(assert (|{top}_t| {y} {z}))"]},
    ]
    for lemma in lemmas:
        expr = f"({lemma} {x} {y} {z})"
        step.append({"check": lemma, "kind": "step_lemma", "expr": expr, "expect": "unsat", "states": ["x", "y", "z"]})
        step.append({"ctx": [f"(assert {expr})"]})
    step.append({"check": "invariant consecution", "kind": "consecution", "expr": f"({invariant} {y})",
                 "expect": "unsat", "states": ["x", "y", "z"]})
    return [{"scope": "base", "items": base}, {"scope": "step", "items": step}]


_PRELUDE = [
    f"(define-fun {_NOT} ((b Bool)) Bool (not b))",
    f"(define-fun {_TRUE} () Bool true)",
]
# After the certificate: the solver must still answer these two as expected.
_SANITY = [
    ("solver sanity (unsat)", f"(push 1)\n(assert ({_NOT} {_TRUE}))\n(check-sat)\n(pop 1)", "unsat"),
    ("solver sanity (sat)", f"(push 1)\n(assert {_TRUE})\n(check-sat)\n(pop 1)", "sat"),
]


def render_checks(scopes: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """All obligations as one solver script, plus the checks in the order their answers arrive."""
    lines: list[str] = []
    checks: list[dict[str, Any]] = []
    for name, text, expect in _SANITY:
        lines.append(text)
        checks.append({"check": name, "kind": "sanity", "expect": expect})
    for scope in scopes:
        lines.append("(push 1)")
        for item in scope["items"]:
            if "ctx" in item:
                lines += item["ctx"]
            elif item["expr"] is None:
                lines.append("(check-sat)")
                checks.append(item)
            else:
                lines += ["(push 1)", f"(assert ({_NOT} {item['expr']}))", "(check-sat)", "(pop 1)"]
                checks.append(item)
        lines.append("(pop 1)")
    return "\n".join(lines) + "\n", checks


def render_counter_model_query(scopes: list[dict[str, Any]], failed: dict[str, Any], terms: Sequence[str]) -> str:
    """The context of the failed obligation without the earlier checks, then its counter-model."""
    lines: list[str] = []
    for scope in scopes:
        if not any(item is failed for item in scope["items"]):
            continue
        for item in scope["items"]:
            if "ctx" in item:
                lines += item["ctx"]
            elif item is failed:
                lines += [f"(assert ({_NOT} {item['expr']}))", "(check-sat)", "(get-value (" + " ".join(terms) + "))"]
                break
    return "\n".join(lines) + "\n"


def _stop_at_first_deviation(expected: Sequence[str]) -> Any:
    """Stdout watcher: true at the first answer that is not the expected one, or at a solver error."""
    seen = 0

    def stop(line: str) -> bool:
        nonlocal seen
        text = line.strip()
        if "(error" in text or "[error]" in text.lower():
            return True
        if text in ("sat", "unsat", "unknown"):
            ok = seen < len(expected) and text == expected[seen]
            seen += 1
            return not ok
        return False

    return stop


def _run_solver(
    solver: str, script: str, cwd: Path, timeout_sec: int, config: FPVConfig, tag: str,
    expected: Optional[Sequence[str]] = None,
) -> Any:
    """
    Run one solver script. With `expected` (the answer each check should give) the solver is stopped
    at the first other answer: what comes after a failed obligation is not needed, and one of the
    later checks could otherwise run into the timeout before the failure is reported.
    """
    _logic, args = SOLVERS[solver]
    path = cwd / f"{tag}.smt2"
    path.write_text(script, encoding="utf-8", newline="\n")
    watch = _stop_at_first_deviation(expected) if expected is not None else None
    if "-in" in args:
        return run_command([config.tool_path(solver), *args], cwd=cwd, timeout_sec=timeout_sec, config=config,
                           stdin_bytes=script.encode("utf-8"), stop_on_stdout=watch)
    return run_command([config.tool_path(solver), *args, path.name], cwd=cwd, timeout_sec=timeout_sec, config=config,
                       stop_on_stdout=watch)


def _solver_error(res: Any) -> Optional[str]:
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        if "(error" in line or "[error]" in line.lower() or line.lower().startswith("error"):
            return line.strip()[:400]
    return None


def _answers(stdout: str) -> list[str]:
    return [ln.strip() for ln in stdout.splitlines() if ln.strip() in ("sat", "unsat", "unknown")]


_MEANING = {
    "reset_safety": "The property itself fails this many steps after reset. This is a reachable violation, not a "
                    "weak certificate: stop writing lemmas and reproduce it with fv_run_sby(mode='bmc', depth=step+1).",
    "initiation": "The invariant is false in a state reached `warmup` steps after reset (`state_values`, state "
                  "`s<warmup>`). It is wrong for the reset state, or the reset sequence needs a larger `warmup`.",
    "target": "State x satisfies the invariant and its successor y violates the property. If x cannot be reached "
              "from reset, the invariant is too weak: add what is unreachable about x. If nothing about x is "
              "unreachable, the property is false: confirm with fv_run_sby(mode='bmc') deeper than `warmup`.",
    "step_lemma": "This step lemma does not follow from the invariant in x, the transitions x -> y -> z and the "
                  "lemmas before it. The values of x, y, z are one case where it is false.",
    "consecution": "x satisfies the invariant and y does not, with all step lemmas available: the invariant is not "
                   "inductive. Look at what changed from x to y; usually a guard is missing (control state, valid "
                   "bit, mask), or a lemma that links the two states.",
    "feasibility": "No state sequence of this length satisfies the harness assumptions from reset, so every later "
                   "check would hold for no reason. The assumptions contradict each other within the reset window.",
}


def _value_text(node: Any) -> str:
    return _render(node)


def _counter_model(
    solver: str, header: str, scopes: list[dict[str, Any]], failed: dict[str, Any], info: dict[str, Any],
    defs: list[dict[str, Any]], signals: Sequence[str], cwd: Path, timeout_sec: int, config: FPVConfig,
) -> dict[str, Any]:
    """State values of one case in which the failed obligation is false. Best effort: never changes the verdict."""
    top = info["top"]
    states = failed["states"]
    regs = [r for r in info["registers"] if not r.startswith("$")]
    omitted = max(0, len(regs) - _MAX_REGISTER_VALUES)
    regs = regs[:_MAX_REGISTER_VALUES]
    wanted = [s for s in signals if s in info["wires"] and s not in regs]
    observers = [d["name"] for d in defs if d["params"] == [d["state_sort"]]][:_MAX_OBSERVERS]

    terms: list[tuple[str, str, str, str]] = []  # (group, state, name, smt term)
    for st in states:
        terms += [("signal", st, n, f"(|{top}_n {n}| {_q(st)})") for n in wanted]
        terms += [("observer", st, n, f"({n} {_q(st)})") for n in observers]
        terms += [("register", st, n, f"(|{top}_n {n}| {_q(st)})") for n in regs]
    if not terms:
        return {}
    query = header + render_counter_model_query(scopes, failed, [t[3] for t in terms])
    res = _run_solver(solver, "(set-option :produce-models true)\n" + query, cwd, timeout_sec, config, "counter_model")
    out = res.stdout
    start = out.find("((")
    if res.timed_out or "sat" not in _answers(out)[:1] or start < 0:
        return {"state_values_note": "the counter-model could not be read back from the solver"}
    try:
        pairs = _parse(_tokens(out[start:]))[0]
    except (CertificateError, IndexError):
        return {"state_values_note": "the counter-model could not be parsed"}
    if len(pairs) != len(terms):
        return {"state_values_note": "the counter-model could not be parsed"}

    values: dict[str, dict[str, str]] = {st: {} for st in states}
    reg_values: dict[str, dict[str, str]] = {}
    for (group, st, name, _term), pair in zip(terms, pairs):
        val = _value_text(pair[1]) if isinstance(pair, list) and len(pair) == 2 else "?"
        if group == "register":
            reg_values.setdefault(name, {})[st] = val
        else:
            values[st][name] = val
    constant: dict[str, str] = {}
    for name, per_state in reg_values.items():
        if len(set(per_state.values())) > 1 or len(states) == 1:
            for st, val in per_state.items():
                values[st][name] = val
        elif len(constant) < _MAX_CONSTANT_REGISTERS:
            constant[name] = next(iter(per_state.values()))
    result: dict[str, Any] = {"state_values": values}
    if len(states) > 1:
        result["registers_equal_in_all_states"] = constant
        hidden = sum(1 for p in reg_values.values() if len(set(p.values())) == 1) - len(constant)
        if hidden > 0:
            result["registers_equal_omitted"] = hidden
    notes = []
    if omitted:
        notes.append(f"{omitted} registers beyond the first {_MAX_REGISTER_VALUES} were not read; name them in `signals`")
    if info["memories"]:
        notes.append(f"memory contents are not shown ({', '.join(info['memories'][:6])}); define an observer for a word you need")
    missing = [s for s in signals if s not in info["wires"]]
    if missing:
        notes.append(f"not wires of the model: {missing[:10]}")
    if notes:
        result["state_values_note"] = "; ".join(notes)
    return result


def check_certificate(
    model: str,
    certificate: str,
    *,
    prop_index: int,
    invariant: str,
    lemmas: Sequence[str] = (),
    warmup: int = 2,
    solver: str = "z3",
    signals: Sequence[str] = (),
    timeout_sec: int = 600,
    workdir: Path,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Run every obligation on an exported model. Raises CertificateError for an unacceptable request."""
    if solver not in SOLVERS:
        raise CertificateError(f"solver must be one of {sorted(SOLVERS)}")
    if warmup < 1:
        raise CertificateError("warmup must be at least 1 (number of transitions after reset before the invariant is required)")
    info = _model_info(model)
    top = info["top"]
    if not any(a["index"] == prop_index for a in info["asserts"]):
        raise CertificateError(f"the model has no assertion with index {prop_index}")
    defs = parse_certificate(certificate, top, model_symbols(model))
    by_name = {d["name"]: d for d in defs}
    state = f"{top}_s"
    for name, arity in [(invariant, 1), *[(lem, 3) for lem in lemmas]]:
        d = by_name.get(name)
        if d is None:
            raise CertificateError(f"`{name}` is not defined in the certificate (defined: {sorted(by_name)[:30]})")
        if d["params"] != [state] * arity or d["sort"] != "Bool":
            what = "the invariant takes one state" if arity == 1 else "a step lemma takes three states (x y z)"
            raise CertificateError(f"`{name}`: {what} of sort |{state}| and returns Bool")
    if len(set(lemmas)) != len(lemmas):
        raise CertificateError("a step lemma is listed twice")

    logic, _args = SOLVERS[solver]
    # The solver reads the definitions as re-written from the parsed form, never the file's own text:
    # what it sees is then exactly the token sequence that was checked above.
    header = (f"(set-logic {logic})\n" + model + "\n" + "\n".join(_PRELUDE) + "\n"
              + "\n".join(d["text"] for d in defs) + "\n")
    scopes = build_obligations(top, prop_index, invariant, list(lemmas), warmup)
    body, checks = render_checks(scopes)

    t0 = time.monotonic()
    res = _run_solver(solver, header + body, workdir, timeout_sec, config, "obligations",
                      expected=[c["expect"] for c in checks])
    solver_sec = round(time.monotonic() - t0, 3)
    answers = _answers(res.stdout)
    result: dict[str, Any] = {
        "status": "UNKNOWN",
        "solver": solver,
        "solver_sec": solver_sec,
        "invariant": invariant,
        "step_lemmas": list(lemmas),
        "warmup": warmup,
        "obligations_total": len(checks) - len(_SANITY),
        "generated_obligations": body,
    }
    error = _solver_error(res)
    if error is not None or (not res.timed_out and not res.stopped_early and res.returncode != 0):
        # Fail closed: after a solver error the answers no longer line up with the checks.
        result.update(status="ERROR", error=error or (res.stdout + res.stderr)[-600:])
        return result

    passed: list[str] = []
    for i, chk in enumerate(checks):
        if i >= len(answers):
            cause = f"the solver gave no answer within {timeout_sec} s" if res.timed_out else "the solver stopped early"
            result.update(status="UNKNOWN", failed_obligation=chk["check"], obligation_kind=chk["kind"],
                          reason=cause, obligations_passed=passed)
            return result
        if answers[i] == chk["expect"]:
            if chk["kind"] != "sanity":
                passed.append(chk["check"])
            continue
        result.update(failed_obligation=chk["check"], obligation_kind=chk["kind"], solver_answer=answers[i],
                      obligations_passed=passed)
        if chk["kind"] == "sanity":
            result.update(status="ERROR", error="the solver failed a sanity check after reading the certificate")
        elif answers[i] == "unknown":
            result.update(status="UNKNOWN", reason="the solver answered `unknown` (quantifiers or non-linear terms?)")
        elif chk["kind"] == "reset_safety":
            result.update(status="DISPROVED", cex_step=chk["step"], meaning=_MEANING["reset_safety"])
        else:
            result.update(status="NOT_PROVED", meaning=_MEANING[chk["kind"]])
            if chk["kind"] != "feasibility":
                result.update(_counter_model(solver, header, scopes, chk, info, defs, signals, workdir,
                                             min(timeout_sec, 300), config))
        return result
    if len(answers) != len(checks):
        result.update(status="ERROR", error=f"{len(answers)} solver answers for {len(checks)} checks")
        return result
    result.update(status="PROVED", obligations_passed=passed)
    return result


def verify_certificate(
    files: Sequence[str | Path],
    top: str,
    property_name: str,
    certificate_file: str | Path,
    invariant: str,
    *,
    step_lemmas: Optional[Sequence[str]] = None,
    warmup: int = 2,
    solver: str = "z3",
    signals: Optional[Sequence[str]] = None,
    aux_files: Optional[Sequence[str | Path]] = None,
    frontend: str = "auto",
    defines: Optional[Sequence[str]] = None,
    include_dirs: Optional[Sequence[str | Path]] = None,
    params: Optional[dict[str, Any]] = None,
    probes: Optional[dict[str, str]] = None,
    cutpoints: Optional[Sequence[str]] = None,
    timeout_sec: int = 600,
    model_out: Optional[str | Path] = None,
    config: FPVConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Export the SMT model of the harness (memories kept as arrays) and check the certificate on it."""
    workdir = create_isolated_workdir("ai4fpv_cert_")
    t0 = time.monotonic()
    try:
        try:
            certificate = Path(certificate_file).read_text(encoding="utf-8")
        except OSError as exc:
            return {"ok": False, "stage": "certificate", "error": f"cannot read the certificate file: {exc}"}
        hdl_local, _aux, _fmap = _stage_files_unique(files, aux_files, workdir)
        resolved_fe, read_lines = build_read_commands(
            hdl_local, top=top, frontend=frontend, defines=defines, include_dirs=include_dirs, params=params,
            formal=True, use_basenames=True, config=config,
        )
        pre_p, _post = build_probe_and_cutpoint_commands(top, probes=probes, cutpoints=cutpoints)
        model_path = workdir / "model.smt2"
        props_json = workdir / "props.json"
        ys_lines = list(read_lines) + [
            *build_probe_keep_commands(top, probes=probes),
            f"prep -top {top}",
            "flatten",
            *pre_p,
            "async2sync",
            "chformal -lower",
            "chformal -live -fair -cover -remove",
            "opt_clean",
            "opt -fast",
            "dffunmap",
            "setundef -anyseq",
            "opt_clean",
            "select t:$assert",
            f"write_json -selected {to_posix_path(props_json)}",
            "select -clear",
            f"write_smt2 -wires {to_posix_path(model_path)}",
        ]
        ys = workdir / "export_smt2.ys"
        ys.write_text("\n".join(ys_lines) + "\n", encoding="utf-8")
        r = run_command([config.tool_path("yosys"), "-q", "-s", str(ys)], cwd=workdir, timeout_sec=240, config=config)
        base: dict[str, Any] = {"frontend": resolved_fe, "top": top, "generated_ys": "\n".join(ys_lines) + "\n"}
        if r.returncode != 0 or not model_path.exists():
            return {"ok": False, "stage": "yosys_smt2_export", "error": r.combined_output[-3000:], **base}
        model = model_path.read_text(encoding="utf-8")
        base["model_sha256"] = hashlib.sha256(model.encode("utf-8")).hexdigest()[:16]
        try:
            info = _model_info(model)
            chosen = _select_property(info["asserts"], property_name, _load_assert_sources(props_json))
            base.update(property=chosen["name"], src=chosen["src"], property_index=chosen["index"])
            if model_out:
                Path(model_out).write_text(model, encoding="utf-8")
                base["model_file"] = str(model_out)
            res = check_certificate(
                model, certificate, prop_index=chosen["index"], invariant=invariant, lemmas=list(step_lemmas or []),
                warmup=warmup, solver=solver, signals=list(signals or []), timeout_sec=timeout_sec,
                workdir=workdir, config=config,
            )
        except CertificateError as exc:
            return {"ok": False, "stage": "certificate", "error": str(exc), **base}
        return {"ok": True, **base, **res, "elapsed_sec": round(time.monotonic() - t0, 3)}
    finally:
        cleanup_workdir(workdir)
