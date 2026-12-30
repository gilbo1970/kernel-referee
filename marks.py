"""Where the loops are and which register holds the index: claims for inductive.py to prove.

from_labels reads them from the labels of hand-written assembly. guess finds them in code that
has no labels, such as compiled C: it runs the function on sample inputs with a breakpoint at
each loop head (trace.c) and looks at the registers at each loop head. Nothing here is trusted.
"""
import hashlib, os, struct, subprocess, tempfile
from pathlib import Path
from angr import claripy
import states
from verifier import Unsupported

HERE = Path(__file__).resolve().parent
LOCS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", *range(16)]
NEVER = 1 << 62

class Endless(Unsupported):
    """The code did not finish on a sample input."""

def from_labels(proj):
    out = []
    for s in proj.loader.main_object.symbols:
        if not s.name.startswith("cut_"): continue
        f = s.name.split("_")
        tag = lambda t: next((int(x[len(t):]) for x in f[3:] if x.startswith(t) and x[len(t):].isdigit()), None)
        if f[1] not in ("boundary", "viable"): raise Unsupported(f"unknown mark {s.name}")
        out.append(dict(addr=s.rebased_addr, name=s.name, loc=f[2], pointer=False, most=0 if f[1] == "boundary" else tag("most"),
                        left=tag("left"), min=tag("min"), min_seen=NEVER, room_seen=NEVER, guess=False))
    return out

def code(proj):
    """Every instruction of the library, by address."""
    main = proj.loader.main_object; out = {}
    for sec in main.sections:
        if sec.is_executable:
            for x in proj.arch.capstone.disasm(proj.loader.memory.load(sec.vaddr, sec.memsize), sec.vaddr): out[x.address] = x
    return out

def target(x):
    return int(x.op_str, 16) if x.mnemonic[0] == "j" and x.op_str.startswith("0x") else None

def places(ins, head):
    """The loop head and the instructions after it: any that every round passes can carry the mark."""
    out, a = [], head
    while a in ins and len(out) < 20:
        x = ins[a]; out.append(a); a += x.size
        if x.mnemonic in ("jmp", "ret", "call"): break
    return out

# Any part of a register: (the whole, is it only the low byte, does writing it replace the whole).
NAMES = {}
for q in LOCS[:15]:
    old = not q[1].isdigit()
    NAMES[q] = NAMES[f"e{q[1:]}" if old else q + "d"] = (q, False, True)
    NAMES[q[1:] if old else q + "w"] = (q, False, False)
    NAMES[(q[1:-1] if q[-1] == "x" else q[1:]) + "l" if old else q + "b"] = (q, True, False)
    if q[-1] == "x": NAMES[q[1] + "h"] = (q, False, False)

def live(ins):
    """For every instruction, the registers whose value may still be read. The low byte of a register,
    written q0, is followed apart from the rest, because compilers write it alone."""
    use, kill, then = {}, {}, {}
    whole = lambda q: {q, q + "0"}
    for a, x in ins.items():
        read, written = ([NAMES[x.reg_name(k)] for k in ks if x.reg_name(k) in NAMES] for ks in x.regs_access())
        u = set().union(*({q + "0"} if low else whole(q) for q, low, _ in read))
        k = set().union(*(whole(q) if full else {q + "0"} if low else set() for q, low, full in written))
        ops = x.op_str.split(", ")
        if x.mnemonic in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]: u -= k
        if x.mnemonic.startswith("cmov"): u |= k
        if x.mnemonic == "push": u = set()                   # saved for the caller, not used
        if x.mnemonic == "ret": u |= whole("rax")
        if x.mnemonic == "call": u |= set().union(*map(whole, ("rdi", "rsi", "rdx", "rcx", "r8", "r9")))
        flags = [{x.reg_name(k) for k in ks} & {"rflags", "eflags", "flags"} for ks in x.regs_access()]
        if flags[0]: u.add("flags")
        if flags[1]: k.add("flags")
        t = target(x)
        then[a] = ([t] if t in ins else []) + ([] if x.mnemonic in ("jmp", "ret") else [a + x.size])
        use[a], kill[a] = u, k
    out = {a: set(u) for a, u in use.items()}; changed = True
    while changed:
        changed = False
        for a in reversed(ins):
            new = use[a] | (set().union(*(out.get(b, set()) for b in then[a])) - kill[a])
            if new != out[a]: out[a] = new; changed = True
    return {a: sorted({q.removesuffix("0") if q not in LOCS else q for q in qs}) for a, qs in out.items()}

def visits(contract, machine):
    """Long inputs that are in each state of the contract's machine after 64 bytes, where loops of any usual step stop."""
    fill = bytes([getattr(contract, "FILL", 0x61)])
    return [((fill * 64)[:64 - len(w)] + w + rest + fill * 150, 0) for w, rest in machine.words.values()]

def samples(contract):
    """Inputs that keep each kind of loop busy: long runs of one thing, with something else in between."""
    fill = bytes([getattr(contract, "FILL", 0x61)]); traps = [bytes.fromhex(t) for t in contract.TRAPS]
    short, long = [fill * n for n in (0, 1, 5, 17, 29, 33, 47, 70, 320)], fill * 2600
    def around(t): return [x[:320] for x in (t * 320, fill * 77 + t * 9 + fill * 320, (t + fill * 45) * 9, (t + fill) * 320)] + [(fill * 320 + t)[-320:]]
    if not getattr(contract, "EXTRA_ARGS", {}):
        return [(d, 0) for d in [*short, long, *(((t + fill * 45) * 60)[:2600] for t in traps), *(d for t in traps for d in around(t)),
                                *(t + fill * k for t in traps for k in (1, 6))]]        # the end soon after an odd position
    # One more argument: any of its bits may choose a loop of its own.
    extra = sorted({v for k in range(0, 65, 7) for v in ((1 << k) - 1, 3 << k)} | {(1 << 64) - 1, (1 << 63) - 1})
    return [(d, x) for k, x in enumerate(x for x in extra if x < 1 << 64)
            for d in [*short, long[:1300], *(around(traps[(k * 5 + j) % len(traps)])[j % 5] for j in range(10))]]

def trace(proj, name, heads, runs):
    source = (HERE / "trace.c").read_bytes()
    exe = Path(tempfile.gettempdir()) / f"referee-trace-{os.getuid()}-{hashlib.sha256(source).hexdigest()[:16]}"
    if not exe.exists():
        tmp = f"{exe}.{os.getpid()}"
        subprocess.run(["clang", "-O2", "-w", str(HERE / "trace.c"), "-o", tmp, "-ldl"], check=True); os.replace(tmp, exe)
    main = proj.loader.main_object
    text = b"".join(struct.pack("<QQ", len(d), x) + d + bytes(-len(d) % 8) for d, x in runs)
    r = subprocess.run([exe, main.binary, name, *(str(h - main.mapped_base) for h in heads)], input=text, capture_output=True, timeout=300)
    if r.returncode == 5: raise Endless("does not finish on a short sample input")
    out = []
    for line in r.stdout.decode().splitlines():
        f = line.split()
        if f[0] == "R": out.append(dict(n=int(f[1]), hits=[], end=None))
        elif f[0] == "E": out[-1]["end"] = int(f[1])
        elif f[0] == "H": out[-1]["hits"].append((int(f[1]) + main.mapped_base, f[2:]))
    for o, (d, x) in zip(out, runs): o["data"], o["extra"] = d, x
    return [o for o in out if o["end"] is not None]

def judge(o, c, memo):
    """How far the input of one run is right, byte by byte."""
    limit, w = 0, bytes([c.before] * c.H)
    for b in o["data"]:
        key = w, b, o["extra"]
        if key not in memo:
            e = c.local_ok([claripy.BVV(x, 8) for x in w], claripy.BVV(b, 8))
            for a in c.args.values(): e = claripy.replace(e, a, claripy.BVV(o["extra"], 64))
            memo[key] = claripy.simplify(e).is_true()
        if not memo[key]: break
        limit += 1; w = (w + bytes([b]))[1:]
    return limit

def between(hits, head, place, outer=()):
    """Every two visits to the head have a visit to the place between them, or to the head of a loop around this one."""
    missing, count = False, {}
    for a, _ in hits:
        count[a] = count.get(a, 0) + 1
        if a in outer and count[a] == 40: return True       # trace.c stops watching a place after this many
        if a == head and missing: return False
        if a == head: missing = True
        if a == place or a in outer: missing = False
    return True

def circles(ins, start, cut):
    """Is there a way through the code from start back to start that passes none of the places in cut?"""
    todo, seen = [start], set()
    while todo:
        x = ins.get(todo.pop())
        if x is None or x.address in seen: continue
        seen.add(x.address); after = [] if x.mnemonic in ("jmp", "ret") else [x.address + x.size]
        if target(x) is not None: after.append(target(x))
        if start in after: return True
        todo += [a for a in after if a not in cut]
    return False

def steady(vals, index, same):
    """The value is a function of the arguments (runs with the same ones agree), or of them and the index."""
    for s in (0, 1, -1):
        rest = {}
        for vs, at, k in zip(vals, index, same): rest.setdefault(k, set()).update((v - s * i) % (1 << 64) for v, i in zip(vs, at))
        if all(len(x) == 1 for x in rest.values()): return True
    return False

def nearby(vals, index, data):
    """The value is always the byte at a fixed distance from the index."""
    return any(all(0 <= i + k < len(b) and b[i + k] == v for vs, at, b in zip(vals, index, data) for v, i in zip(vs, at)) for k in range(-4, 5))

def begins(vals, index, runs, unfinished, lag):
    """The value is where the unfinished text begins: the end of the last whole character, say."""
    return all(i > limit or i >= lag and v == i - lag - (unfinished(data, i - lag) or 0) for vs, at, (data, limit) in zip(vals, index, runs) for v, i in zip(vs, at))

def keeps_state(q, vals, led_to, machine):
    """Does q hold a number for each state of the contract's machine, and perhaps one more after an error?"""
    for bits in (64, 32, 8, 6, 5):
        by = {}
        for vs, ss in zip(vals, led_to):
            for v, s in zip(vs, ss): by.setdefault(s, set()).add(v % (1 << bits))
        error = by.pop(None, None)
        if len(by) < 2 or any(len(x) > 1 for x in by.values()) or error and len(error) > 1: continue
        numbers = {s: min(x) for s, x in by.items()}; used = set(numbers.values())
        if len(used) < 2 or error and error & used: continue
        none = min(error) if error else next(v for v in range(1 << 16) if v not in used)
        return dict(at=q, bits=bits, numbers=numbers, none=none, error=bool(error), machine=machine)

def guess(proj, contract, nested=False):
    """nested: a round may also be cut by the loop around it. That allows more places, and slower proofs."""
    from inductive import Local
    c, ins, base = Local(contract), code(proj), proj.loader.main_object.mapped_base
    heads = sorted({target(x) for x in ins.values() if target(x) is not None and target(x) <= x.address and target(x) in ins})
    # The start of a helper function is a good place too: it says how far the caller got, in the simplest form.
    main = proj.loader.main_object; entry = main.get_symbol(contract.NAME).rebased_addr
    helpers = {s.rebased_addr for s in main.symbols if s.is_function and s.rebased_addr in ins} - {entry}
    heads = sorted({*heads, *helpers})
    if not heads: return []
    alive = live(ins); spots = {h: [h] if h in helpers else places(ins, h) for h in heads}
    machine = states.machine(Local(contract))
    runs = trace(proj, contract.NAME, sorted({a for p in spots.values() for a in p}), samples(contract) + (visits(contract, machine) if machine else [])); right, memo = {}, {}
    for o in runs:
        o["limit"] = judge(o, c, right); o["at"] = {}
        for a, f in o["hits"]: o["at"].setdefault(a, []).append(f)
    def unfinished(data, at):
        w = (bytes([c.before] * c.H) + data[:at])[-c.H:]
        if w not in memo:
            last = [claripy.BVV(b, 8) for b in w]
            memo[w] = next((j for j in range(c.longest) if claripy.simplify(c.pending(j, last)).is_true()), None)
        return memo[w]
    ends = {h: max((x.address for x in ins.values() if target(x) == h), default=h) for h in heads}
    around = {h: {g for g in heads if g < h and ends[g] > ends[h]} - helpers for h in heads}
    led = {}
    def state_of(data, at, limit):
        """The state of the contract's own machine after these bytes, None if there was an error."""
        w = (bytes([c.before] * c.H) + data[:at])[-c.H:]
        if at <= limit and w not in led: led[w] = machine.of(w)
        return led[w] if at <= limit else None
    marks = {}
    for h in heads:
        found = []
        for place in spots[h]:
            if not all(between(o["hits"], h, place, around[h] if nested else ()) for o in runs): break      # a round may miss it
            seen = [(o, o["at"][place]) for o in runs if place in o["at"]]
            if h not in helpers and not any(len(o["at"][place]) > 1 for o, _ in seen): continue            # not a loop on any sample
            same = [(o["n"], o["extra"]) for o, _ in seen]
            number = lambda k: [[int(f[k].lstrip("p")) for f in fs] for _, fs in seen]
            for k, loc in enumerate(LOCS):
                if isinstance(loc, str) and loc not in alive[place]: continue      # a leftover that nobody reads
                kinds = {f[k][0] == "p" for _, fs in seen for f in fs}
                if len(kinds) != 1: continue
                vals = number(k)
                over = any(not 0 <= v <= o["limit"] for (o, _), vs in zip(seen, vals) for v in vs)
                if any(not 0 <= v <= o["n"] for (o, _), vs in zip(seen, vals) for v in vs) or over and not machine: continue
                if len(set(map(min, vals))) == 1 and all(len(set(vs)) == 1 for vs in vals): continue      # does not move
                if all(v == o["n"] for (o, _), vs in zip(seen, vals) for v in vs): continue                        # just the length
                if any(b < a for vs in vals for a, b in zip(vs, vs[1:])): continue
                # Whatever else is still needed must be recoverable from the index, or the mark would forget it.
                gone = [q for q in alive[place] if q not in (loc, "flags") and not steady(number(LOCS.index(q)), vals, same)
                        and not nearby(number(LOCS.index(q)), vals, [o["data"] for o, _ in seen])]
                state = None
                for lag in (0, 1) if machine and gone and all(v >= 1 for vs in vals for v in vs) else (0,) if machine and gone else ():
                    led_to = [[state_of(o["data"], v - lag, o["limit"]) for v in vs] for (o, _), vs in zip(seen, vals)]
                    if state := next((dict(x, lag=lag) for q in gone if (x := keeps_state(q, number(LOCS.index(q)), led_to, machine))), None): break
                if state: gone.remove(state["at"])
                if over and not (state and state["error"]): continue
                gone = [q for q in gone if not any(begins(number(LOCS.index(q)), vals, [(o["data"], o["limit"]) for o, _ in seen], unfinished, lag) for lag in (0, 1))]
                # A pointer into the buffer and the length left there: neither is known, but together they are.
                for a in list(gone):
                    for b in list(gone):
                        if a < b and a in gone and b in gone and steady([[x + y for x, y in zip(xs, ys)] for xs, ys in
                                zip(number(LOCS.index(a)), number(LOCS.index(b)))], vals, same): gone.remove(a); gone.remove(b)
                lost = len(gone) + ("flags" in alive[place])
                pend = [unfinished(o["data"], v) for (o, _), vs in zip(seen, vals) for v in vs if v <= o["limit"]]
                if state and state["error"]: pend = [x for x in pend if x is not None] or [None]
                if None in pend: continue
                ends = {o["n"] - v for (o, _), vs in zip(seen, vals) for v in vs}      # always the same distance from the end?
                far = ends.pop() if len(ends) == 1 and len({o["n"] for o, _ in seen}) > 2 else None
                found.append(dict(addr=place, name=f"loop_{place - base:x}", loc=loc, pointer=kinds.pop(), most=max(pend), left=far, min=None, state=state,
                                  min_seen=min(map(min, vals)), room_seen=min(o["n"] - max(vs) for (o, _), vs in zip(seen, vals)), guess=True,
                                  total=sum(map(sum, vals)), lost=lost))
        if found:                                       # the furthest index says the most about what was checked
            m = min(found, key=lambda m: (m["lost"], -m["total"], m["addr"])); marks.setdefault(m["addr"], m)
    out = [m for m in marks.values() if not m["lost"]]
    def longest(m, others):
        """How often a run comes to this mark without passing one of the others."""
        cut, most = {x["addr"] for x in others} - {m["addr"]}, 0
        for o in runs:
            k, count = 0, {}
            for a, _ in o["hits"]:
                k = 0 if a in cut else k + (a == m["addr"]); most = max(most, k)
                count[a] = count.get(a, 0) + 1
                if count[a] == 40: break                    # trace.c stops watching a place after this many
        return most
    # A mark that every round leaves for another one is not needed, and it may forget what was just checked.
    # The samples may miss a round, for example two characters of two bytes in a row, so the code must agree.
    for m in sorted(out, key=lambda m: m["total"]):
        if m["addr"] not in helpers and longest(m, out) <= 1 and not circles(ins, m["addr"], {x["addr"] for x in out} - {m["addr"]}): out.remove(m)
    # A mark that forgets something is a last resort, for a loop that would otherwise never be cut. A loop
    # that always ends after a few rounds needs none: its rounds are simply executed.
    for m in sorted((m for m in marks.values() if m["lost"]), key=lambda m: m["lost"]):
        if longest(m, out) > c.longest + 1: out.append(m)
    return out
