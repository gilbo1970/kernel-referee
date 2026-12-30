"""The contract as a machine with finitely many states, for code that keeps such a state in a register.

machine(c) derives it from the contract alone: two histories are the same state if no text that
follows can tell them apart. sigma(last) then says which state the last H bytes lead to. Code has
its own number for each state. marks.py guesses which, and inductive.py proves it on every round, so
neither the machine nor the numbers have to be trusted.
"""
from angr import claripy

def compiled(e, names):
    """A claripy expression over bytes as a fast Python function."""
    OPS = {"__eq__": "==", "__ne__": "!=", "ULE": "<=", "ULT": "<", "UGE": ">=", "UGT": ">", "__le__": "<=", "__lt__": "<", "__ge__": ">=", "__gt__": ">"}
    def text(x):
        if x.op == "BVV": return str(x.concrete_value)
        if x.op == "BVS": return names[x.args[0]]
        if x.op == "BoolV": return str(bool(x.args[0]))
        a = [text(y) for y in x.args]
        if x.op == "And": return "(" + " and ".join(a) + ")"
        if x.op == "Or": return "(" + " or ".join(a) + ")"
        if x.op == "Not": return f"(not {a[0]})"
        if x.op == "If": return f"({a[1]} if {a[0]} else {a[2]})"
        if x.op in OPS and len(a) == 2: return f"({a[0]}{OPS[x.op]}{a[1]})"
        raise ValueError(x.op)
    return eval(f"lambda {','.join(names.values())}: {text(e)}")

def edges(e, names, out, seen):
    """Where the comparisons of these bytes with constants cut the range of a byte."""
    if e.hash() in seen: return out
    seen.add(e.hash()); inner = [a for a in e.args if isinstance(a, claripy.ast.Base)]
    if e.variables & names and any(a.op == "BVV" for a in inner):
        v = next(a for a in inner if a.op == "BVV").concrete_value
        at = {"__lt__": (v,), "ULT": (v,), "__ge__": (v,), "UGE": (v,), "__le__": (v + 1,), "ULE": (v + 1,), "__gt__": (v + 1,), "UGT": (v + 1,)}
        out |= {x for x in (at.get(e.op, (v, v + 1)) if inner[-1].op == "BVV" else (v, v + 1)) if x < 256}
    for a in inner: edges(a, names, out, seen)
    return out

class Machine:
    def __init__(self, c, most=20000):
        H = c.H; vs = [claripy.BVS(f"h{k}", 8, explicit_name=True) for k in range(H + 1)]
        e = c.local_ok(vs[:H], vs[H]); ok = compiled(e, {v.args[0]: v.args[0] for v in vs})
        # Bytes the contract cannot tell apart, first as a part of the history, then as the next byte.
        def split(names):
            cut = sorted({0, 256} | edges(e, names, set(), set())); return list(zip(cut, cut[1:]))
        self.ranges = split({v.args[0] for v in vs[:H]}); new = [a for a, _ in split({vs[H].args[0]} | {v.args[0] for v in vs[:H]})]
        self.kind = [k for k, (a, b) in enumerate(self.ranges) for _ in range(a, b)]
        rep = [a for a, _ in self.ranges]; pad = (self.kind[c.before],) * H
        nexts, todo = {}, [pad]
        while todo:
            h = todo.pop()
            if h in nexts: continue
            nexts[h] = {b: h[1:] + (self.kind[b],) for b in new if ok(*(rep[x] for x in h), b)}
            if len(nexts) > most: raise ValueError("the contract has too many histories")
            todo += nexts[h].values()
        part = dict.fromkeys(nexts, 0)                                 # split until nothing that follows tells two apart
        while True:
            sign = {h: (part[h], tuple((k, part[t]) for k, t in n.items())) for h, n in nexts.items()}
            ids = {s: k for k, s in enumerate(sorted(set(sign.values())))}
            new = {h: ids[sign[h]] for h in nexts}
            if len(ids) == len(set(part.values())): break
            part = new
        self.H, self.part, self.first, self.count = H, part, part[pad], len(set(part.values()))
        self.dead = {part[h] for h, n in nexts.items() if not n}
        self.words = self.examples(nexts, pad)
        self.tree = self.grow([(h, s) for h, s in part.items()], H - 1)
    def examples(self, nexts, pad):
        """For each state a shortest text that leads to it, and a shortest one that leads on to finished text."""
        def shortest(start, there):
            todo, seen = [(start, b"")], {start}
            for h, w in todo:
                if there(h): return w
                for b, t in nexts[h].items():
                    if t not in seen: seen.add(t); todo.append((t, w + bytes([b])))
        out = {}
        for s in sorted(set(self.part.values()) - self.dead):
            w = shortest(pad, lambda h: self.part[h] == s); h = pad
            for b in w: h = nexts[h][b]
            out[s] = (w, shortest(h, lambda t: self.part[t] == self.first) or b"")
        return out
    def grow(self, rows, at):
        """A decision tree over the last byte, then the one before it, and so on. Unreachable histories go anywhere."""
        if len({s for _, s in rows}) == 1: return rows[0][1]
        by = {}
        for h, s in rows: by.setdefault(h[at], []).append((h, s))
        out = []
        for k in sorted(by):
            sub = self.grow(by[k], at - 1)
            if out and out[-1][2] == sub: out[-1] = (out[-1][0], self.ranges[k][1], sub)
            else: out.append((self.ranges[k][0], self.ranges[k][1], sub))
        return (at, out) if len(out) > 1 else out[0][2]
    def of(self, data):
        """The state after these bytes, which have to be right, or None if nothing right can follow them."""
        k = self.part.get(tuple(self.kind[b] for b in data[-self.H:]))
        return None if k in self.dead else k
    def sigma(self, last, value):
        """value(state) for the state that the last H bytes lead to."""
        def go(t):
            if not isinstance(t, tuple): return value(t)
            at, out = t; e = go(out[-1][2])
            for lo, hi, sub in reversed(out[:-1]): e = claripy.If(claripy.ULT(last[at], hi), go(sub), e)
            return e
        return go(self.tree)

def machine(c):
    try: return Machine(c)
    except (ValueError, KeyError, AttributeError): return None                      # not a contract of this kind
