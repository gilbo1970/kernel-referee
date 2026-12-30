"""Independent verifier: works on the final machine code, never on the source.

It knows nothing about who produced a candidate or how. For one concrete buffer
length and alignment it executes the binary symbolically over ALL buffer contents and argument
values, and proves on every path that
  * the return value meets the goal's contract,
  * reads stay inside the buffer / own constants / own stack, writes in own stack,
  * callee-saved registers and the stack pointer are restored.
Usage: verifier.py GOAL_DIR LIB ARCH N[:SKEW]...  -> one JSON object per line with
"kind": proven, violation (a real counterexample), unsupported (this verifier cannot
decide, for example an unknown instruction) or engine (the verifier itself failed;
the traceback goes to stderr). Only "proven" lets a candidate through.
"""
import importlib.util, json, logging, sys, time, traceback
import angr
from angr import claripy
from angr.engines.vex.claripy import irop
logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
logging.getLogger("pyvex").setLevel(logging.CRITICAL)

class KeepLow:
    """ARM64 "zero the top bits of a vector register", which angr 10.0.10 lacks."""
    _float = False
    def __init__(self, bits): self.bits = bits
    def calculate(self, x):
        return claripy.Concat(claripy.BVV(0, 128 - self.bits), x.raw_to_bv()[self.bits - 1:0])
for top in (64, 96, 112, 120):
    irop.operations.setdefault(f"Iop_ZeroHI{top}ofV128", KeepLow(128 - top))

BASE, RET = 0x10000000, 0x0DEAD000
ABI = {
    "x86_64": dict(args=["rdi", "rsi", "rdx", "rcx"], ret="rax", sp="rsp", pop=8,
                   saved=["rbx", "rbp", "r12", "r13", "r14", "r15"]),
    "aarch64": dict(args=["x0", "x1", "x2", "x3"], ret="x0", sp="sp", pop=0,
                    saved=[f"x{i}" for i in range(19, 30)]
                          + [f"d{i}" for i in range(8, 16)]),
}

class Violation(Exception):
    pass

class Unsupported(Exception):
    pass

def concrete(x, what):
    """An int, or Unsupported when the value depends on the input."""
    if isinstance(x, int): return x
    if x is None or x.concrete_value is None:
        raise Unsupported(f"data-dependent {what}")
    return x.concrete_value

_lemmas = {}
def spread(k, w, bits):
    """x*k as non-overlapping copies of x, for x < 2^w. Used only once proven equal."""
    if (k, w) not in _lemmas:
        at = [i for i in range(bits) if k >> i & 1]
        good = 0 < len(at) <= 16 and all(b - a >= w for a, b in zip(at, at[1:])) and at[-1] + w <= bits
        form = lambda x: _copies(x, at, w, bits)
        if good:
            x, s = claripy.BVS("x", w), claripy.Solver()
            good = not s.satisfiable(extra_constraints=[form(x) != claripy.ZeroExt(bits - w, x) * k])
        _lemmas[k, w] = form if good else None
    return _lemmas[k, w]

def _copies(x, at, w, bits):
    parts, pos = [], 0
    for i in at:
        if i > pos: parts.insert(0, claripy.BVV(0, i - pos))
        parts.insert(0, x); pos = i + w
    if pos < bits: parts.insert(0, claripy.BVV(0, bits - pos))
    return claripy.Concat(*parts) if len(parts) > 1 else parts[0]

def simplify_mul(state):
    """Broadcasting a byte with a multiply stalls the solver; rewrite it as copies."""
    e = state.inspect.attrs.tmp_write_expr
    if getattr(e, "op", "") != "__mul__" or len(e.args) != 2: return
    a, b = e.args
    if a.concrete: a, b = b, a
    if not b.concrete or a.concrete: return
    a = claripy.simplify(a)
    w = len(a)
    if a.op == "ZeroExt": x = a.args[1]
    elif a.op == "Concat" and a.args[0].concrete and a.args[0].concrete_value == 0:
        x = a[w - len(a.args[0]) - 1:0]
    else: return
    f = spread(b.concrete_value, len(x), w)
    if f: state.inspect.attrs.tmp_write_expr = f(x)

def absorb(state, facts):
    """Keep the path condition small. Each new constraint C is replaced by simple
    facts F from the contract only if the solver proves C -> F and F -> C, so the
    condition stays exactly equivalent. Returns whether the path is feasible."""
    # Identify constraints by content: angr may merge or drop entries of its list, so a
    # position in it means nothing.
    known, seen = state.globals.get("known", ()), state.globals.get("seen", frozenset())
    new = [c for c in state.solver.constraints if c.hash() not in seen]
    if not new: return True
    for c in new:
        near = [f for f in facts if f.variables <= c.variables]
        near = [f for f in near if not sat([c, claripy.Not(f)])] if near else []
        exact = near and not sat(near + [claripy.Not(c)])
        known += tuple(near) if exact else (c,)
    state.globals["known"], state.globals["seen"] = known, seen | {c.hash() for c in new}
    return sat(known)

def sat(constraints, limit=None):
    """An undecided query raises an error, it never counts as impossible."""
    s = claripy.Solver(timeout=limit and limit * 1000); s.add(list(constraints))
    return s.satisfiable()

def possible(constraints, limit=5):
    """False only if the constraints are known to contradict each other. Used to drop dead paths,
    where a path kept by mistake costs time but proves nothing."""
    try: return sat(constraints, limit)
    except claripy.ClaripySolverInterruptError: return True

def load_contract(goal_dir):
    s = importlib.util.spec_from_file_location("contract", f"{goal_dir}/contract.py")
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    return m

def verify(proj, contract, arch, n, skew=0, max_steps=200000, data=None):
    BUF = BASE + skew
    abi = ABI[arch]
    st = proj.factory.blank_state(
        addr=proj.loader.main_object.get_symbol(contract.NAME).rebased_addr,
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
                     angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                     angr.options.LAZY_SOLVES})
    data = data or [claripy.BVS(f"b{i}", 8, explicit_name=True) for i in range(n)]
    for i, b in enumerate(data):
        st.memory.store(BUF + i, b)
    regs, view = contract.symbolic_args(BUF, n, data)
    facts = contract.facts(view)
    for name, v in zip(abi["args"], regs):
        setattr(st.regs, name, v)
    sp0 = st.solver.eval(getattr(st.regs, abi["sp"])) & ~0xF
    if arch == "x86_64":                     # return address is on the stack
        sp0 -= 8
        st.memory.store(sp0, claripy.BVV(RET, 64), endness=proj.arch.memory_endness)
    else:
        st.regs.x30 = RET
    setattr(st.regs, abi["sp"], sp0)
    before = {r: getattr(st.regs, r) for r in abi["saved"]}
    consts = [(s.min_addr, s.max_addr + 1) for s in proj.loader.main_object.segments
              if not s.is_writable]
    low = sp0 - 4096
    readable = [(BUF, BUF + n), (low, sp0 + abi["pop"])] + consts

    def access(kind, state):
        a = getattr(state.inspect.attrs, f"mem_{kind}_address")
        size = getattr(state.inspect.attrs, f"mem_{kind}_length")
        a, size = concrete(a, f"{kind} address"), concrete(size, f"{kind} size")
        ok = readable if kind == "read" else [(low, sp0)]
        if not any(lo <= a and a + size <= hi for lo, hi in ok):
            where = f"buf{a-BUF:+d}" if abs(a - BUF) < 1 << 16 else hex(a)
            raise Violation(f"out-of-bounds {kind}: {size} bytes at {where}, buffer length {n}")
    st.inspect.b("mem_read", when=angr.BP_BEFORE, action=lambda s: access("read", s))
    st.inspect.b("mem_write", when=angr.BP_BEFORE, action=lambda s: access("write", s))

    st.inspect.b("tmp_write", when=angr.BP_BEFORE, action=simplify_mul)

    todo, paths, steps = [st], 0, 0
    while todo:
        s = todo.pop()
        if not absorb(s, facts):
            continue
        steps += 1
        if steps > max_steps:
            raise Unsupported("step limit reached")
        if s.addr == RET:
            paths += 1
            bad = [("wrong result", claripy.Not(contract.post(view, getattr(s.regs, abi["ret"]))))]
            bad += [(f"clobbers {r}", getattr(s.regs, r) != v) for r, v in before.items()]
            bad.append(("stack pointer not restored",
                        getattr(s.regs, abi["sp"]) != sp0 + abi["pop"]))
            for why, cond in bad:
                if cond.is_false(): continue
                q = claripy.Solver(); q.add([*s.globals.get("known", ()), cond])
                if q.satisfiable():
                    # one model for everything, so the counterexample is consistent
                    out = claripy.BVS("out", 64, explicit_name=True)
                    q.add(out == getattr(s.regs, abi["ret"]))
                    def ev(e):
                        k = q.eval(e, 1)[0]; q.add(e == k); return k
                    cex, got = contract.show(view, ev), ev(out)
                    raise Violation(f"{why}: input {cex} returned {got}")
            continue
        # A branch successor may be infeasible (lazy solving): absorb() drops it above,
        # before any of its instructions are executed.
        succ = proj.factory.successors(s)
        if succ.unconstrained_successors:
            raise Unsupported("jump to a data-dependent address")
        todo += succ.flat_successors
    if not paths:
        raise Unsupported("no path returns")
    return paths

if __name__ == "__main__":
    sys.modules["verifier"] = sys.modules["__main__"]        # one copy of the exceptions
    bounded = "--bounded" in sys.argv                        # force one proof per length
    goal_dir, lib, arch, *ns = [a for a in sys.argv[1:] if a not in ("--bounded", "--triaged")]
    contract = load_contract(goal_dir)
    proj = angr.Project(lib, auto_load_libs=False)
    for item in ns:                          # LENGTH or LENGTH:SKEW (buffer address mod 64)
        n, skew = map(int, (item + ":0").split(":")[:2])
        t = time.time()
        try:
            if contract.MODE == "inductive" and not bounded:
                import inductive
                r = dict(kind="proven", **inductive.verify(proj, contract, "--triaged" in sys.argv))
            else:
                r = dict(kind="proven", paths=verify(proj, contract, arch, n, skew))
        except Violation as e:
            r = dict(kind="violation", reason=str(e))
        except (Unsupported, angr.errors.SimUnsupportedError,
                angr.errors.SimIRSBNoDecodeError) as e:
            r = dict(kind="unsupported", reason=str(e)[:200] or type(e).__name__)
        except Exception as e:
            traceback.print_exc()
            r = dict(kind="engine", reason=f"{type(e).__name__}: {str(e)[:200]}")
        print(json.dumps(dict(n=n, skew=skew, secs=round(time.time() - t, 2), **r)), flush=True)
        if r["kind"] != "proven":
            break
