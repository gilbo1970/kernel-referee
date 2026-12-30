"""Proof for every length, by induction over the loops of the binary.

A mark is an address together with claims that hold whenever the code arrives there. Code
between two marks is executed symbolically once, for an arbitrary index i, an arbitrary length n
and arbitrary buffer contents. With a mark in every loop that is all of the code. Claims are
not facts: each one is proven at every arrival, and only then assumed when leaving.

  index  a register or stack slot holds i, or a pointer to buf+i. No byte before i is wrong.
  most   at most this many bytes before i belong to a value ("character") that is not finished
  ahead  the byte at i, if there is one, was already checked and is right too
  even   i is a multiple of this power of 2
  min    i is at least this;   left  exactly this many bytes remain;   room  at least this many

Marks come from two places. Assembly can carry labels, cut_KIND_REG[_leftK][_minK][_mostK]_NAME
with KIND boundary (most 0) or viable. Code from a compiler has none: then marks.py runs the
function on sample inputs and guesses them from the registers it sees
at the loop heads. A wrong guess can only make the proof fail.

What a "character" is comes from the goal's contract. Everything else about a mark is inferred:
registers and stack slots that hold a constant, a value computed only from buf, n and the other
argument, a value at a fixed distance from i or a byte next to i, are kept if every arrival agrees.

Decoders that are state machines need two claims more. The contract is itself a machine with a few
states (states.py), and the code has its own number for each:
  state  a register holds the number of the state that the bytes before i lead to. If the code has an
         error number too, a round can also start with that one, and then nothing is known about the
         bytes: the code must keep the error, or start over at index 0.
  begins a register holds the place where the unfinished character starts, or i if there is none
Both may lag one byte behind the index. A counter of the bytes of a value, with a limit, is such a machine too.
A read of a constant table at a place that depends on the data gets its exact value from the binary.
"""
import multiprocessing, os, time
import angr
from angr import claripy
import marks
import verifier as V
from verifier import Unsupported, Violation

BUFADDR = claripy.BVS("buf", 64, explicit_name=True)
N = claripy.BVS("n", 64, explicit_name=True)
I = claripy.BVS("i", 64, explicit_name=True)
ZERO = claripy.BVV(0, 64)
WINDOW, LO, HI = 0x20000000, -64, 320
LAG = 1                                # a compiler may look at the next byte before it counts the last one
TABLE = 0x30000000                     # a table entry chosen by the data is put here before it is read
D = {c: claripy.BVS(f"d{c}", 8, explicit_name=True) for c in range(LO, HI)}
PLACE = {b.args[0]: c for c, b in D.items()}
GPR = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
CARRIED = GPR + [f"ymm{k}" for k in range(16)]
KINDS = {"boundary": 0, "viable": None}
MODES = {"dflag": 1, "sseround": 0}   # the direction of string instructions and the rounding mode
ROOM = 512                            # the most that min and room ever claim
FAMILIES = [(1, ZERO), (1, BUFADDR), (-1, N), (1, -N), (-1, ZERO), (-1, BUFADDR + N), (0, ZERO)]
BYTE = 2                              # a form like the ones above: the register holds the byte at index + k

def byte_at(k, moved=0):
    """The byte at index + k as a 64-bit value, seen from where the index was `moved` bytes ago."""
    c = moved + k.concrete_value - ((k.concrete_value >> 63) << 64)
    return D[c].zero_extend(56) if c in D else None

def flat(c):
    """Split a conjunction, and split "wide value == 0" into one condition per byte."""
    if c.op == "And":
        return [x for a in c.args for x in flat(a)]
    if c.op == "__eq__":
        a, b = c.args
        if getattr(a, "concrete", False): a, b = b, a
        if getattr(b, "concrete", False) and isinstance(a, claripy.ast.BV) and b.concrete_value == 0 and len(a) >= 16 and len(a) % 8 == 0:
            return [claripy.simplify(a[k + 7:k] == 0) for k in range(0, len(a), 8)]
    return [c]

def constant(e, constraints):
    """The signed value of e if the constraints leave only one, else None. An undecided question counts as
    None, which is always safe: a claim is dropped, or a step counts as unknown."""
    if e.concrete: v = e.concrete_value; return v - ((v >> 63) << 64)
    if e.depth > 60 and any(v in PLACE for v in e.variables): return None         # a state that nobody explained: slow to find out
    mine = {"i", "n", "buf"}
    for names in (mine, mine | e.variables)[: 1 + (bool(e.variables - mine) and e.depth <= 40)]:      # what is known about the data, if the formula is simple
        s = claripy.Solver(timeout=60000); s.add([c for c in constraints if c.variables <= names and (c.variables <= mine or c.depth <= 40)])
        try:
            v = s.eval(e, 1)[0]
            if not s.satisfiable(extra_constraints=[e != v]): return v - ((v >> 63) << 64)
        except claripy.ClaripySolverInterruptError: pass
    return None

def cases(e, constraints, most=12):
    """All signed values e can take, or None if there are more than `most`."""
    vs = values(e, [c for c in constraints if c.variables & (e.variables | {"i", "n"})], most)
    if vs is None or any(not LO < v < HI for v in vs): vs = values(e, constraints, most)       # the rest may exclude some
    return vs

def values(e, constraints, most):
    s = claripy.Solver(); s.add(constraints)
    vs = s.eval(e, most + 1)
    if len(vs) > most or s.satisfiable(extra_constraints=[e != v for v in vs]): return None
    return sorted(v - ((v >> 63) << 64) for v in vs)

class Path:
    def __init__(self, constraints):
        self.cs = [x for c in constraints for x in flat(claripy.simplify(c))]
        self.cs = [c for c in self.cs if not c.is_true()]
    def model_against(self, goal):
        """None if the path implies goal, else a satisfying counterexample."""
        neg = claripy.simplify(claripy.Not(goal))
        if neg.is_false(): return None
        near = [c for c in self.cs if c.variables & neg.variables]
        if not V.sat([*near, neg]): return None       # fewer assumptions: still a proof
        s = claripy.Solver(); s.add([*self.cs, neg])
        return s if s.satisfiable() else None

class Local:
    """One view of both kinds of contract. Those with a HISTORY judge a byte by the bytes before it and
    pack a status into the result. utf8_valid_prefix has the older form: three bytes, and no status."""
    def __init__(self, c):
        self.name, self.lemmas = c.NAME, c.lemmas
        self.args, self.max_len = getattr(c, "EXTRA_ARGS", {}), getattr(c, "MAX_LEN", 1 << 62)
        self.before = getattr(c, "BEFORE", 0)            # what the bytes before the buffer count as, any finished value will do
        if hasattr(c, "HISTORY"):
            self.H, self.longest = c.HISTORY, c.LONGEST
            self.pending, self.local_ok, self.explains, self.unpack = c.pending, c.local_ok, c.explains, c.unpack
        else:
            self.H, self.longest = 3, 4
            self.pending = lambda j, last: c.pending(j, *last) if j <= 3 else claripy.false()
            self.local_ok = lambda last, b: c.local_ok(*last, b)
            self.explains = lambda status, rest, left: claripy.And(
                *[claripy.Not(claripy.And(claripy.UGE(left, L), c.is_char(rest[:L]))) for L in range(1, 5)])
            self.unpack = lambda ret: (None, ret)
    def unfinished(self, most, last):
        """At most `most` bytes at the end of `last` are unfinished."""
        return claripy.Or(*[self.pending(j, last) for j in range((self.H if most is None else most) + 1)])

class Split(Exception):
    """A read whose distance from the index depends on the data. Each distance becomes a path of its own."""

class Proof:
    def __init__(self, proj, contract, found):
        self.p, self.c = proj, Local(contract)
        self.H = self.c.H
        self.back = self.H if self.H < self.c.longest else 0
        main = proj.loader.main_object
        self.entry = dict(name="entry", addr=main.get_symbol(contract.NAME).rebased_addr, loc=None, most=0, left=None, min=None)
        self.marks = {m["addr"]: m for m in found}
        self.sp0 = 0x7FFF0000 - 8
        self.saved = {r: claripy.BVS(f"in_{r}", 64, explicit_name=True) for r in V.ABI["x86_64"]["saved"]}
        self.still = {"buf", "n", *(v.args[0] for v in self.c.args.values()), *(v.args[0] for v in self.saved.values())}
        self.lengths = [{"n"}, *({v.args[0]} for v in self.c.args.values())]
        self.consts = [(s.min_addr, s.max_addr + 1) for s in main.segments if not s.is_writable]

    def need(self, path, goal, what):
        s = path.model_against(goal)
        if s is None: return
        val = lambda e: s.eval(e, 1)[0]
        window = {}
        for c in range(-self.H, 64):
            v = val(D[c]); s.add(D[c] == v); window[c] = v
        raise Unsupported(f"not proven: {what}", window)

    # ---- where things are kept: a register, or a stack slot at a fixed distance from the entry
    def get(self, s, loc):
        if isinstance(loc, str): return getattr(s.regs, loc)
        return s.memory.load(self.sp0 - loc, 8, endness="Iend_LE", disable_actions=True, inspect=False)

    def put(self, s, loc, v):
        if isinstance(loc, str): setattr(s.regs, loc, v)
        else: s.memory.store(self.sp0 - loc, v, endness="Iend_LE", disable_actions=True, inspect=False)

    def index_at(self, s, mark):
        loc = mark["loc"]
        if not isinstance(loc, str):                 # marks.py counts slots from rsp, here they count from the entry
            loc = self.sp0 - (V.concrete(s.regs.rsp, "stack pointer") + 8 * loc)
        v = self.get(s, loc)
        return claripy.simplify(v - BUFADDR if mark["pointer"] else v), loc

    def start(self, mark, known, bad=False):
        """bad: the machine in the register has met an error, and nothing is known about the bytes."""
        c, entry = self.c, mark["loc"] is None
        st = self.p.factory.blank_state(addr=mark["addr"], add_options={
            angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS, angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY, angr.options.LAZY_SOLVES})
        st.options.discard(angr.options.SIMPLIFY_CONSTRAINTS)
        i = ZERO if entry else I
        for k, b in D.items():
            st.memory.store(WINDOW + k, claripy.BVV(c.before, 8) if entry and k < 0 else b)
        st.regs.rsp = known["rsp"]
        # Nothing is known about the flags at a mark. angr starts with known ones, so hide them: operation 0
        # means that cc_dep1 holds the flags themselves.
        st.regs.cc_op, st.regs.cc_dep1 = 0, claripy.BVS("flags", 64) & 0x8D5
        self.put(st, 0, claripy.BVV(V.RET, 64))
        same = []                                        # all the forms hold together until one is dropped
        for loc, forms in known["kept"].items():
            v, *more = [i + b if m == 1 else b - i if m == -1 else byte_at(b) if m == BYTE else b for m, b in forms]
            self.put(st, loc, v); same += [v == x for x in more]
        for a, b, total in known["sums"]:                # one of the two follows from the other
            if b in known["kept"]: a, b = b, a
            if b not in known["kept"]: self.put(st, b, total - self.get(st, a))
        for loc, b, lag in known["begins"]:
            if bad: continue
            if loc in known["kept"]: same.append(self.get(st, loc) == self.begun(i, mark, 0, lag) + b)
            else: self.put(st, loc, self.begun(i, mark, 0, lag) + b)
        pre = [claripy.ULE(N, c.max_len), claripy.ULE(i, N), claripy.ULE(BUFADDR, 1 << 62)]
        if not entry:
            self.put(st, known["loc"], I + BUFADDR if mark["pointer"] else I)
            # Bytes before the buffer cannot be read. They are given the same value as at entry.
            pre += [claripy.Or(claripy.UGE(I, k), D[-k] == c.before) for k in range(1, max(self.back, LAG) + self.H + 1)]
            # No byte before i is wrong. Code may step back over an unfinished character, so if the H bytes
            # do not reach past it, the same is said about the bytes before them.
            if mark.get("state"):
                q, spec = known["state"], mark["state"]
                v = claripy.BVV(spec["none"], spec["bits"]) if bad else self.number(mark, self.last(mark, -spec["lag"]))
                if not bad: pre.append(v != spec["none"])
                self.put(st, q, v if spec["bits"] == 64 else claripy.Concat(claripy.BVS("rest", 64 - spec["bits"]), v))
            if self.back and not bad:
                pre.append(c.unfinished(None, self.last(mark, -self.back)))
                pre += [c.local_ok(self.last(mark, -k), D[-k]) for k in range(1, self.back + 1)]
            if not bad: pre.append(c.unfinished(known["most"], self.last(mark, 0)))
            if known["ahead"] and not bad: pre.append(claripy.Or(i == N, c.local_ok(self.last(mark, 0), D[0])))
            if known["even"] > 1: pre.append(I & (known["even"] - 1) == 0)
            if known["min"]: pre.append(claripy.UGE(I, known["min"]))
            if known["room"]: pre.append(claripy.UGE(N, known["room"])); pre.append(claripy.ULE(I, N - known["room"]))
            if known["left"] is not None: pre.append(N - I == known["left"])
        st.solver.add(*pre, *same, *known["facts"])
        self.bad, self.given = bad, [c for c in pre if not c.variables & {"n", "buf"}]

        def access(kind, s):
            at = s.inspect.attrs
            a, size = getattr(at, f"mem_{kind}_address"), getattr(at, f"mem_{kind}_length")
            size = V.concrete(size, f"{kind} size")
            if isinstance(a, int): a = claripy.BVV(a, 64)
            if a.concrete:
                a = a.concrete_value
                ok = [(self.sp0 - 4096, self.sp0 + 8)] + self.consts if kind == "read" else [(self.sp0 - 4096, self.sp0)]
                if not any(lo <= a and a + size <= hi for lo, hi in ok):
                    raise Unsupported(f"{kind} of {size} bytes at {a:#x}, outside the buffer, constants and stack")
                return
            if kind == "write": raise Unsupported("write to a computed address")
            if kind == "read" and "buf" not in a.variables:
                self.summarize(s, mark)
                path = Path(s.solver.constraints)
                s.memory.store(TABLE, self.table(s, claripy.simplify(a), size, path), endness="Iend_BE", disable_actions=True, inspect=False)
                at.mem_read_address = claripy.BVV(TABLE, 64); return
            path = Path(s.solver.constraints)
            far = claripy.simplify(a - BUFADDR - i)
            off = s.globals.get("offsets", {}).get(far.hash())
            if off is None: off = constant(far, path.cs)
            if off is None: raise Split(far, path.cs)
            if not (LO <= off and off + size <= HI): raise Unsupported(f"read at index{off:+d} is outside the window")
            if self.proving:
                what = f"read of {size} bytes at index{off:+d} stays inside the buffer"
                if off < 0: self.need(path, claripy.UGE(i, -off), what)
                self.need(path, claripy.ULE(i + (off + size), N), what)
            at.mem_read_address = claripy.BVV(WINDOW + off, 64)
        st.inspect.b("mem_read", when=angr.BP_BEFORE, action=lambda s: access("read", s))
        st.inspect.b("mem_write", when=angr.BP_BEFORE, action=lambda s: access("write", s))
        return st, i

    # ---- code that keeps the state of a machine in a register (states.py has the machine)
    def at_state(self, s, mark):
        """The register that holds the state, counted from the entry if it is a stack slot, and its value."""
        q = mark["state"]["at"]
        if not isinstance(q, str): q = self.sp0 - (V.concrete(s.regs.rsp, "stack pointer") + 8 * q)
        return q, claripy.simplify(self.get(s, q)[mark["state"]["bits"] - 1:0])

    def number(self, mark, last):
        """The number that the code should hold after these bytes. `none` where no valid text leads."""
        st = mark["state"]
        return st["machine"].sigma(last, lambda k: claripy.BVV(st["numbers"].get(k, st["none"]), st["bits"]))

    def begun(self, at, mark, t, lag):
        """Where the text that is not finished yet begins: the index, less the unfinished bytes before it.
        The index is t bytes after the mark, or 0 if t is None. lag: the last bytes do not count yet."""
        last = [claripy.BVV(self.c.before, 8)] * self.H if t is None else self.last(mark, t - lag)
        at = at - lag
        u = claripy.BVV(self.c.longest, 64)
        for j in reversed(range(self.c.longest)): u = claripy.If(self.c.pending(j, last), claripy.BVV(j, 64), u)
        return at - u

    def table(self, s, a, size, path):
        """A read of a constant table at a place that depends on the data. The entries are taken from the
        binary, so the value is exact: a chain of ranges of the index, one range for each run of equal entries."""
        name = next(iter(a.variables)) if len(a.variables) == 1 else None
        x = D[PLACE[name]] if name in PLACE else a
        if x is not a:
            at = lambda b: claripy.simplify(claripy.replace(a, x, claripy.BVV(b, 8)))
            first = at(0).concrete_value; step = (at(1).concrete_value - first) % (1 << 64)
            if V.sat([a != first + step * x.zero_extend(56)]): x = a
            else: rows = [(b, (first + step * b) % (1 << 64)) for b in range(256)]
        if x is a:
            if sum(v in PLACE for v in a.variables) > self.H + 1 and a.depth > 40: raise Unsupported("a table is read at a place that depends on many earlier bytes, and no state explains it")
            near = [c for c in path.cs if c.variables & a.variables]
            q = claripy.Solver(); q.add(near); rows = [(v, v) for v in sorted(q.eval(a, 1025))]
            if len(rows) > 1024: raise Unsupported("read address is not index + constant, and not in a table of up to 1024 entries")
        inside = lambda v: any(lo <= v and v + size <= hi for lo, hi in self.consts)
        for b, v in rows:
            if not inside(v): self.need(path, x != b, f"table read at {v:#x} stays inside the constants")
        runs = []
        for b, v in rows:
            if inside(v):
                raw = int.from_bytes(self.p.loader.memory.load(v, size), "big")
                if not runs or runs[-1][1] != raw: runs.append((b, raw))
        if not runs: raise Unsupported("table read outside the constants")
        e = claripy.BVV(runs[0][1], 8 * size)
        for b, raw in runs[1:]: e = claripy.If(claripy.UGE(x, b), claripy.BVV(raw, 8 * size), e)
        return e

    def summarize(self, s, mark):
        """After each byte that a machine has consumed, replace the growing formula in its register by a new
        variable and what is proven about it: it is the error number, or the bytes were right and it is the
        number of the state they lead to. This says less than the formula, so it can only lose a proof."""
        if mark.get("state") is None: return
        spec = mark["state"]; q, v = self.at_state(s, mark)
        done, right, claim, was = s.globals.get("machine", (-spec["lag"], [], claripy.true(), None))
        if v.concrete or was is not None and v is was: return
        new = [PLACE[x] for x in v.variables if x in PLACE and PLACE[x] >= done]
        if not new: return
        t = max(new) + 1
        if t > done + 8: return
        sigma = self.number(mark, self.last(mark, t)); used = {*spec["numbers"].values(), spec["none"]}
        right2 = right + [self.c.local_ok(self.last(mark, k), D[k]) for k in range(done, t)]
        for w in (spec["bits"], *(b for b in (32, 8, 6, 5) if b < spec["bits"])):          # the rest may be left over
            if len({u % (1 << w) for u in used}) < len(used): break
            x = claripy.BVS("state", w); none = spec["none"] % (1 << w)
            said = claripy.Or(*[x == none] * spec["error"], *([] if self.bad else [claripy.And(*right2, x == sigma[w - 1:0], x != none)]))
            if V.sat([*self.given, claim, claripy.Not(claripy.replace(said, x, v[w - 1:0]))]): continue
            self.put(s, q, x if w == 64 else claripy.Concat(claripy.BVS("rest", 64 - w), x))
            s.solver.add(said); s.globals["machine"] = (t, right2, said, self.at_state(s, mark)[1]); return

    def last(self, mark, t):
        """The H bytes before index i+t. Before the start of the buffer, all are `before`."""
        return [claripy.BVV(self.c.before, 8) if mark["loc"] is None and k < 0 else D[k] for k in range(t - self.H, t)]

    # ---- first pass: what does every arrival agree on?
    def forms(self, v, at, path, d):
        """All ways to write v as s*index + fixed, as (s, fixed), or as a byte near the index."""
        if v.concrete or v.variables <= self.still: out = [(0, v)]
        else: out = []
        if len(v) != 64: return out
        if len(v.variables) == 1 and (x := next(iter(v.variables))) in PLACE and d is not None and abs(PLACE[x] - d) <= 4:
            k = claripy.BVV(PLACE[x] - d, 64)
            return out + [(BYTE, k)] * (path.model_against(v == byte_at(k, d)) is None)
        for s, base in FAMILIES[:-1]:
            if not base.variables <= v.variables | at.variables | {"n"}: continue
            k = constant(v - (at if s == 1 else -at) - base, path.cs)
            if k is not None: out.append((s, claripy.simplify(base + k)))
        return out

    def limit(self, path, holds, most):
        """The largest K <= most for which holds(K) is implied, by bisection."""
        if path.model_against(holds(most)) is None: return most
        lo, hi = 0, most
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if path.model_against(holds(mid)) is None: lo = mid
            else: hi = mid
        return lo

    def loosen(self, path, to, most, last):
        """A limit on unfinished bytes that was only guessed is raised as far as this arrival needs."""
        while to["guess"] and most is not None and path.model_against(self.c.unfinished(most, last)) is not None:
            most = most + 1 if most + 1 < self.H else None
        return most

    def left(self, path, at, to, left):
        """A guessed distance from the end is dropped if this arrival has another one."""
        return None if to["guess"] and left is not None and path.model_against(N - at == left) is not None else left

    def learn(self, s, mark, i, to, old):
        """What is known at the mark `to`, after one more arrival. Returns old itself if nothing is lost."""
        path = Path(s.solver.constraints); at, loc = self.index_at(s, to)
        rsp = V.concrete(s.regs.rsp, "stack pointer")
        least = lambda K: claripy.UGE(at, K)
        ds = [d] if (d := constant(at - i, path.cs)) is not None else cases(at - i, path.cs)
        most = to["most"] if old is None else old["most"]
        state, right = (self.at_state(s, to) if to.get("state") else (None, None)), []
        if state[0] is not None and to["state"]["error"]: right = [state[1] != to["state"]["none"]]
        restart = ds is None and path.model_against(at == 0) is None
        ends = [(path, None)] * restart                    # where the arrivals are, None: at the start
        for d in [] if restart or self.bad else ds or [None]:
            p = path
            if right or ds and len(ds) > 1: p = Path([]); p.cs = [*path.cs, *right, *[at - i == d] * (d is not None)]
            if right and not V.possible(p.cs): continue
            ends.append((p, d if d is not None and LO + self.H + LAG < d < HI else False))
            most = None if d is None or not LO + 2 * self.H < d < HI - self.H else self.loosen(p, to, most, self.last(mark, d))
        begins = lambda v, b, lag: all(t is not False and p.model_against(v == self.begun(at, mark, t, lag) + b) is None for p, t in ends)
        even = 32 if old is None else old["even"]            # the index is a multiple of this: unrolled loops stop at exactly n & -4
        while even > 1 and path.model_against(at & (even - 1) == 0) is not None: even //= 2
        def right_ahead(p, t):                               # t is None after a restart: then the next byte is any byte
            if t is None: return p.model_against(self.c.local_ok([claripy.BVV(self.c.before, 8)] * self.H, claripy.BVS("any", 8))) is None
            return t is not False and p.model_against(claripy.Or(at == N, self.c.local_ok(self.last(mark, t), D[t]))) is None
        ahead = (old is None or old["ahead"]) and all(right_ahead(p, t) for p, t in ends)
        room = lambda K: claripy.And(claripy.UGE(N, K), claripy.ULE(at, N - K))
        if old is None:
            here = {r: getattr(s.regs, r) for r in CARRIED if r not in (loc, state[0])}
            here.update({k: self.get(s, k) for k in range(8, self.sp0 - rsp + 129, 8) if k not in (loc, state[0])})     # with the red zone below rsp
            kept = {k: f for k, v in here.items() if (f := self.forms(claripy.simplify(v), at, path, ds[0] if ds and len(ds) == 1 else None))}
            free = [r for r in GPR if r in here]         # a pointer and the length left there may stay known only together
            sums = [(a, b, t) for k, a in enumerate(free) for b in free[k + 1:] for t in (BUFADDR + N, N) if constant(here[a] + here[b] - t, path.cs) == 0]
            first = [(k, b, lag) for k, v in here.items() for b in (claripy.BVV(0, 64), BUFADDR) for lag in range(LAG + 1) if len(v) == 64 and v.depth <= 60 and begins(v, b, lag)]
            return dict(rsp=rsp, loc=loc, state=state[0], even=even, ahead=ahead, begins=first, most=most, kept=kept, sums=sums, facts=[c for c in path.cs if c.variables in self.lengths],
                        min=self.limit(path, least, min(ROOM, to["min_seen"])), room=self.limit(path, room, min(ROOM, to["room_seen"])),
                        left=self.left(path, at, to, to["left"]), lost=0)
        if (rsp, loc, state[0]) != (old["rsp"], old["loc"], old["state"]): raise Unsupported(f"{to['name']}: the stack has a different depth on each arrival")
        now, kept = claripy.simplify(at), {}
        for k, fs in old["kept"].items():
            v = self.get(s, k)
            here = lambda b: byte_at(b, ds[0]) if ds and len(ds) == 1 else None
            fs2 = [(m, b) for m, b in fs if (here(b) is not None and path.model_against(v == here(b)) is None if m == BYTE else constant(v - b if m == 0 else v - b - now if m == 1 else v - b + now, path.cs if m else ()) == 0)]
            if fs2: kept[k] = fs2
        sums = [(a, b, t) for a, b, t in old["sums"] if constant(self.get(s, a) + self.get(s, b) - t, path.cs) == 0]
        begin = [(k, b, lag) for k, b, lag in old["begins"] if begins(self.get(s, k), b, lag)]
        facts = [c for c in old["facts"] if path.model_against(c) is None]
        lo = old["min"] if path.model_against(least(old["min"])) is None else self.limit(path, least, old["min"])
        ro = old["room"] if path.model_against(room(old["room"])) is None else self.limit(path, room, old["room"])
        left = self.left(path, at, to, old["left"])
        size = lambda kept, facts: ([len(f) for f in kept.values()], len(facts))
        if (even, ahead, most, lo, ro, left, len(sums), len(begin)) == (old["even"], old["ahead"], old["most"], old["min"], old["room"], old["left"], len(old["sums"]), len(old["begins"])) and size(kept, facts) == size(old["kept"], old["facts"]): return old
        lost = old["lost"] + ((lo, ro) != (old["min"], old["room"]))
        if lost > 6: lo = ro = 0                         # shrinks a little each time: give the limits up
        return dict(old, even=even, ahead=ahead, begins=begin, left=left, most=most, kept=kept, sums=sums, facts=facts, min=lo, room=ro, lost=lost)

    # ---- second pass: every claim, at every arrival
    def arrive(self, s, mark, i, to, edges):
        self.summarize(s, mark)
        path = Path(s.solver.constraints); status = None
        for r, v in MODES.items(): self.need(path, getattr(s.regs, r) == v, f"{r} is left as it was")
        if to is None:
            for r, v in self.saved.items(): self.need(path, getattr(s.regs, r) == v, f"{r} is restored")
            self.need(path, s.regs.rsp == self.sp0 + 8, "stack pointer is restored")
            status, at = self.c.unpack(s.regs.rax); name = "the result"
        else: at, name = self.index_at(s, to)[0], to["name"]
        self.need(path, claripy.ULE(at, N), f"{name}: index within the buffer")
        if to is not None:
            left = dict(self.known_at)[to["addr"]]["left"]
            if left is not None: self.need(path, N - at == left, f"{name}: bytes left")
            if to["min"] is not None: self.need(path, claripy.UGE(at, to["min"]), f"{name}: index is at least {to['min']}")
        d = constant(at - i, path.cs)
        steps, state, spec = [d], None, to and to.get("state")
        if spec: state = self.at_state(s, to)[1]
        if d is None and to is not None and path.model_against(at == 0) is None:       # starts over: nothing has to be known
            pad = [claripy.BVV(self.c.before, 8)] * self.H
            self.need(path, self.c.pending(0, pad), f"{name}: the start of the buffer is not inside a character")
            if spec: self.need(path, claripy.And(state == self.number(to, pad), state != spec["none"]), f"{name}: the machine starts over as well")
            edges.add((mark["name"], to["name"], None)); return
        if self.bad:
            if not spec: raise Unsupported(f"{name}: reached after an error, without starting over")
            self.need(path, state == spec["none"], f"{name}: an error is not forgotten")
        if d is None:                          # it depends on the data: each possible step becomes a path of its own
            steps = cases(at - i, path.cs) or [None]
        for d in steps:
            p = path
            if len(steps) > 1: p = Path([]); p.cs = [*path.cs, at - i == d]
            if to is not None: edges.add((mark["name"], to["name"], d))
            if self.bad: continue
            if spec:
                if spec["error"]:                        # with the error number, nothing is claimed about the bytes
                    q = Path([]); q.cs = [*p.cs, state != spec["none"]]; p = q
                    if not V.possible(p.cs): continue
                if d is None: raise Unsupported(f"{name}: index moves by an amount that depends on the data")
                self.need(p, claripy.And(state == self.number(to, self.last(mark, d - spec["lag"])), state != spec["none"]), f"{name}: the machine is in the state that the bytes lead to")
            self.arrive_after(p, mark, at, i, d, to, name, status, dict(self.known_at)[to["addr"]]["most"] if to else 0)

    def arrive_after(self, path, mark, at, i, d, to, name, status, most):
        if d is None:
            if most is not None:
                raise Unsupported(f"{name}: index moves by an amount that depends on the data")
            t = 0                                   # it may move forward too, but only over bytes that were checked
            while path.model_against(claripy.ULE(at, i + t)) is not None:
                if t == 64: raise Unsupported(f"{name}: index moves far, by an amount that depends on the data")
                self.need(path, claripy.Or(claripy.ULE(at, i + t), self.c.local_ok(self.last(mark, t), D[t])), f"{name}: does not skip unchecked bytes")
                t += 1
            return
        if d < LO + 2 * self.H + 1: raise Unsupported(f"{name}: step back too long")
        if d > HI - self.H - 1: raise Unsupported(f"{name}: step too long")
        for t in range(d):
            self.need(path, self.c.local_ok(self.last(mark, t), self.last(mark, t + 1)[-1]), f"{name}: byte {t} of the step is right")
        if most == 0:
            self.need(path, self.c.pending(0, self.last(mark, d)), f"{name}: does not stop inside a character")
        elif most is not None:                    # with the bytes right, this limits the unfinished ones
            self.need(path, self.c.unfinished(most, self.last(mark, d)), f"{name}: at most {most} unfinished bytes")
        if to is None:
            rest = [D[d + k] for k in range(self.c.longest)]
            self.need(path, self.c.explains(status, rest, N - at), "the result is right about what follows")

    def modes(self, mark):
        return (False, True) if mark.get("state") and mark["state"]["error"] else (False,)

    def segment(self, mark, known, visit, max_steps=20000):
        """Execute everything from a mark up to the next marks. visit(state, i, mark or None) sees each arrival."""
        rs = [self.one_segment(mark, known, visit, max_steps, bad) for bad in self.modes(mark)]
        return tuple(map(sum, zip(*rs)))

    def one_segment(self, mark, known, visit, max_steps, bad):
        st, i = self.start(mark, known, bad); stack, steps, paths = [st], 0, 0
        while stack:
            s = stack.pop(); steps += 1
            if steps > max_steps: raise Unsupported(f"{mark['name']}: step limit reached, probably a loop without a mark")
            if not V.possible(Path(s.solver.constraints).cs): continue
            if s.addr == V.RET or (s.addr in self.marks and s is not st):
                paths += 1; visit(s, i, self.marks.get(s.addr)); continue
            seen = s.globals.get("seen_at", {}); times = seen.get(s.addr, 0) + 1
            if times > 24: raise Unsupported(f"{mark['name']}: a loop without a usable mark")
            s.globals["seen_at"] = {**seen, s.addr: times}
            stack += self.after(s)
        return paths, steps

    def after(self, s):
        """The states that follow s, up to the next branch or mark."""
        try: succ = self.p.factory.successors(s, extra_stop_points=set(self.marks))
        except Split as e:
            far, cs = e.args; many = cases(far, cs); out = []
            if not many: raise Unsupported("read address is not index + constant")
            for v in many:
                t = s.copy(); t.solver.add(far == v)
                t.globals["offsets"] = {**s.globals.get("offsets", {}), far.hash(): v}; out.append(t)
            return out
        if succ.unconstrained_successors: raise Unsupported("jump to a data-dependent address")
        return succ.flat_successors

    def comes_back(self, mark):
        """Can the code return to this mark with the index where it was? Runs on through the other marks."""
        known = dict(self.known_at)[mark["addr"]]; self.proving = False
        return any(self.comes_back_from(mark, known, bad) for bad in self.modes(mark))

    def comes_back_from(self, mark, known, bad):
        st, i = self.start(mark, known, bad); stack, steps = [st], 0
        while stack:
            s = stack.pop(); steps += 1
            if steps > 3000: return True
            cs = Path(s.solver.constraints).cs
            if s.addr == V.RET or not V.possible(cs): continue
            if s.addr in self.marks and s is not st:
                if not V.possible([*cs, self.index_at(s, self.marks[s.addr])[0] == i]): continue       # moved on
                if s.addr == mark["addr"]: return True
            stack += self.after(s)
        return False

    def infer(self):
        """Start from the first arrival at each mark and drop whatever a later one does not confirm, until
        nothing changes. Nothing is proven here: the second pass checks the outcome."""
        self.proving = False
        first = dict(rsp=self.sp0, loc=None, state=None, even=1, ahead=False, begins=[], most=0, facts=[], sums=[], min=0, room=0, left=None,
                     kept={r: [(0, v)] for r, v in {"rdi": BUFADDR, "rsi": N, **self.c.args, **self.saved}.items()})
        known, todo = {}, [self.entry]
        while todo:                                      # one round: every mark in question, in parallel
            def look(n):
                mark, seen = todo[n], {}
                def visit(s, i, to):
                    if to is None: return
                    old = seen.get(to["addr"], known.get(to["addr"])); seen[to["addr"]] = self.learn(s, mark, i, to, old)
                self.segment(mark, first if mark is self.entry else known[mark["addr"]], visit)
                return n, {a: k for a, k in seen.items() if k is not known.get(a)}
            before, again, changed = dict(known), [], set()
            for n, news in in_parallel(look, len(todo)):
                for a, k in news.items():
                    if a in before: k = self.both(known[a], k)
                    elif a in known: again.append(todo[n]); continue     # two first impressions: look again, starting from one of them
                    known[a] = k; changed.add(a)
            todo = [m for m in (self.entry, *self.marks.values()) if m["addr"] in changed or m in again]
        self.known = [(self.entry, first)] + [(self.marks[a], k) for a, k in sorted(known.items())]

    def both(self, a, b):
        """What two reports agree on. Both only took things away from the same earlier one."""
        kept = {k: f for k, fs in a["kept"].items() if (f := [x for x in fs if any(x[0] == y[0] and x[1].hash() == y[1].hash() for y in b["kept"].get(k, []))])}
        have = {c.hash() for c in b["facts"]}
        same = {(x, y, t.hash()) for x, y, t in b["sums"]}
        starts = {(k, v.hash(), lag) for k, v, lag in b["begins"]}
        return dict(a, ahead=a["ahead"] and b["ahead"], even=min(a["even"], b["even"]), kept=kept, begins=[(k, v, lag) for k, v, lag in a["begins"] if (k, v.hash(), lag) in starts], sums=[(x, y, t) for x, y, t in a["sums"] if (x, y, t.hash()) in same], facts=[c for c in a["facts"] if c.hash() in have], min=min(a["min"], b["min"]), room=min(a["room"], b["room"]),
                    lost=max(a["lost"], b["lost"]), left=a["left"] if a["left"] == b["left"] else None,
                    most=None if None in (a["most"], b["most"]) else max(a["most"], b["most"]))

    def prove_one(self, n):
        mark, known = self.known[n]; edges = set(); self.proving = True
        for bad in self.modes(mark):
            if not V.sat(self.start(mark, known, bad)[0].solver.constraints): raise RuntimeError(f"{mark['name']}: contradictory claims would prove anything")
        def visit(s, i, to):
            self.arrive(s, mark, i, to, edges)
            if to is not None:
                k = dict(self.known_at)[to["addr"]]
                if self.learn(s, mark, i, to, k) is not k: raise Unsupported(f"{to['name']}: what is assumed there does not hold on every arrival")
        return (*self.segment(mark, known, visit), edges)

    def run(self):
        for what, claim in self.c.lemmas():
            if V.sat([claripy.Not(claim)]): raise RuntimeError(f"contract lemma fails: {what}")
        pad = [claripy.BVV(self.c.before, 8)] * self.H
        if self.back and V.sat([claripy.Not(claripy.And(self.c.pending(0, pad), self.c.local_ok(pad, pad[0])))]):
            raise RuntimeError("contract: a byte before the buffer must count as a finished character")
        self.infer()
        self.known_at = [(m["addr"], k) for m, k in self.known[1:]]
        paths = steps = 0; edges = set()
        for p, s, e in in_parallel(self.prove_one, len(self.known)): paths += p; steps += s; edges |= e
        self.terminates(edges)
        return dict(paths=paths, steps=steps, marks=len(self.known) - 1)

    def terminates(self, edges):
        """The index never passes n, so it is enough that every cycle of marks moves it forward in total.
        A step of unknown size (None) may go back any distance, so it may not lie on a cycle.

        A cycle that seems to stand still may be impossible: what is known about the bytes ahead is
        forgotten at a mark. If no code moves the index back, it is then enough to find a mark that
        the code never returns to with the same index. It is passed at most n+1 times, so a run
        without an end would have to avoid it from some point on, and it can be left out."""
        edges = set(edges)
        while (stuck := standstill(edges)) is not None:
            a, why = stuck
            if why or any(d is None or d < 0 for _, _, d in edges): raise Unsupported(why or f"{a}: a loop may not advance, termination not proven")
            names = {m["name"]: m for m in self.marks.values()}
            still = {(a, b) for a, b, d in edges if d == 0}
            for x in sorted({a for a, _ in still} & {b for _, b in still}):
                if not self.comes_back(names[x]): break
            else: raise Unsupported(f"{a}: a loop may not advance, termination not proven")
            edges = {e for e in edges if x not in e[:2]}

def standstill(edges):
    """(mark, reason) for a cycle that may not advance, or None if there is none."""
    names = sorted({x for a, b, _ in edges for x in (a, b)})
    reach = {(a, b) for a, b, _ in edges}
    for k in names: reach |= {(a, b) for a in names for b in names if (a, k) in reach and (k, b) in reach}
    for a, b, d in edges:
        if d is None and (b, a) in reach: return a, f"{a} to {b}: may go back inside a loop, termination not proven"
    # The least total step between any two marks. A cycle whose total is 0 or less is refused:
    # with every step made 1/m smaller, that is exactly a cycle with a negative total.
    m = len(names) + 1; far = float("inf")
    least = {(a, b): far for a in names for b in names}
    for a, b, d in edges:
        if d is not None: least[a, b] = min(least[a, b], d * m - 1)
    for k in names:
        for a in names:
            for b in names: least[a, b] = min(least[a, b], least[a, k] + least[k, b])
    return next(((a, None) for a in names if least[a, a] < 0), None)

def in_parallel(f, count):
    """f(0), f(1), ... in forked processes, one per core. The first failure stops the rest."""
    out, left = [], list(range(count)); running = {}
    ctx = multiprocessing.get_context("fork")
    def work(k, pipe):
        try: r = ("ok", f(k))
        except Unsupported as e: r = (type(e).__name__, e.args)
        except angr.errors.SimError as e: r = ("Unsupported", (f"{type(e).__name__}: {e}",))
        except BaseException as e: r = ("RuntimeError", (f"{type(e).__name__}: {e}",))
        pipe.send(r); pipe.close(); os._exit(0)
    try:
        while left or running:
            while left and len(running) < (os.cpu_count() or 1):
                a, b = ctx.Pipe(False); p = ctx.Process(target=work, args=(left.pop(0), b)); p.start(); b.close(); running[a] = p
            for a in multiprocessing.connection.wait(list(running)):
                p = running.pop(a)
                try: kind, r = a.recv()
                except EOFError: raise RuntimeError("a proof process died")
                p.join()
                if kind != "ok": raise {"Unsupported": Unsupported, "RuntimeError": RuntimeError}[kind](*r)
                out.append(r)
    finally:
        for p in running.values(): p.terminate(); p.join()
    return out

def hunt(proj, contract, window, triaged, budget=25):
    """The proof failed. Look for a real counterexample by emulating concrete inputs."""
    t = time.time()
    tests, a = [], bytes([getattr(contract, "FILL", 0x61)])
    if window:                                  # the state in which the proof got stuck
        h = getattr(contract, "HISTORY", 3); w = bytes(window[c] for c in range(-h, 64))
        for pad in (0, 32 - h, 33 - h, 64 - h, 96 - h, 128 - h): tests += [a * pad + w[k:] for k in (h, 0)]
        tests += [a * (64 - h) + w[:32 + h], a * 32 + w[h:]]
    if not triaged:                             # triage has already tried far more than these
        seeds = [bytes.fromhex(x) for x in contract.TRAPS]
        tests = [a * n for n in range(18)] + seeds + tests
        tests += [a * at + b"\xff" + a * (620 - at) for at in range(164, 420, 32)]   # wide loops
        tests += [a * n for n in (31, 32, 33, 34, 35, 36, 63, 64, 65, 67, 128, 131, 160, 200)]
        for k, s in enumerate(seeds):
            for at in (31, 62, 64 - len(s), 97 + k % 7): tests.append(a * at + s + a * (k % 3 * 20))
    for x in tests:
        if time.time() - t > budget: break
        V.verify(proj, contract, "x86_64", len(x), 0, data=[claripy.BVV(b, 8) for b in x])   # raises Violation

def verify(proj, contract, triaged=False):
    if not proj.loader.main_object.arch.name == "AMD64": raise Unsupported("induction is implemented for x86-64 only")
    try:
        found = marks.from_labels(proj)
        if found: return Proof(proj, contract, found).run()
        found = marks.guess(proj, contract)
        try: return Proof(proj, contract, found).run()
        except Unsupported:
            other = marks.guess(proj, contract, nested=True)
            if [m["addr"] for m in other] == [m["addr"] for m in found]: raise
            return Proof(proj, contract, other).run()
    except marks.Endless: raise                     # emulating it would not finish either
    except Unsupported as e:
        hunt(proj, contract, e.args[1] if len(e.args) > 1 else None, triaged)
        raise Unsupported(e.args[0])
