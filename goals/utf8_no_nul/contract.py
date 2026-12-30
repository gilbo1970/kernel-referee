"""Formal contract of utf8_no_nul. This file is trusted: review it, not the code.

The longest prefix that is valid UTF-8 and holds no zero byte. GLib and PostgreSQL both define
valid text this way: a zero byte ends their strings, so text may not contain one.

CHARS is the table of well-formed byte sequences from RFC 3629 section 4. Everything
else is derived from it: a prefix is valid when it splits into such characters, and the
answer is the longest valid prefix.
"""
from angr import claripy
NAME = "utf8_no_nul"
MAX_LEN = (1 << 31) - 1          # PostgreSQL passes the length as an int, so nothing is claimed beyond it
MODE = "inductive"               # proven for every length, see inductive.py
PROVE_UP_TO = 0
BEFORE = 0x61                    # bytes before the buffer count as finished text, and a zero would be an error.
                                 # No code may read them, and the proofs hold with 0x7F as well. The proof from the entry covers length 0
BASELINE_FILE = "baseline.c"

T = (0x80, 0xBF)
CHARS = [
    [(0x01, 0x7F)],
    [(0xC2, 0xDF), T],
    [(0xE0, 0xE0), (0xA0, 0xBF), T], [(0xE1, 0xEC), T, T],
    [(0xED, 0xED), (0x80, 0x9F), T], [(0xEE, 0xEF), T, T],
    [(0xF0, 0xF0), (0x90, 0xBF), T, T], [(0xF1, 0xF3), T, T, T], [(0xF4, 0xF4), (0x80, 0x8F), T, T],
]

def within(b, r):
    return claripy.And(claripy.UGE(b, r[0]), claripy.ULE(b, r[1]))

def is_char(bs):
    """The bytes bs are exactly one well-formed character."""
    return claripy.Or(claripy.false(), *[claripy.And(*map(within, bs, row)) for row in CHARS if len(row) == len(bs)])

def splits(bs):
    """ok[k]: the first k bytes split into well-formed characters, for k = 0..len(bs)."""
    ok = [claripy.true()]
    for k in range(1, len(bs) + 1):
        ok.append(claripy.Or(*[claripy.And(ok[k - L], is_char(bs[k - L:k])) for L in range(1, min(k, 4) + 1)]))
    return ok

# ---- concrete length: used to search for counterexamples
def symbolic_args(buf, n, data):
    return [claripy.BVV(buf, 64), claripy.BVV(n, 64)], data

def post(data, ret):
    want = claripy.BVV(0, 64)
    for k, ok in enumerate(splits(data)):
        want = claripy.If(ok, claripy.BVV(k, 64), want)
    return ret == want

def show(data, ev):
    return f"len={len(data)} buf={bytes(ev(b) for b in data).hex(' ')}"

def facts(view):
    return []

# ---- unbounded proof: a local form of validity, proven equivalent to CHARS by lemmas()
# The names below are helpers. inductive.py refuses to run unless lemmas() holds.
def lead(b, k):                  # b announces more than k bytes, k = 1..3
    return claripy.UGE(b, {1: 0xC0, 2: 0xE0, 3: 0xF0}[k])

def pair(a, b):                  # b may follow the lead byte a
    return claripy.Or(*[claripy.And(within(a, row[0]), within(b, row[1])) for row in CHARS if len(row) > 1])

def pending(j, p3, p2, p1):
    """The last j bytes started a character that is not finished; older ones are done."""
    fresh = [claripy.Not(lead(x, k)) for x, k in ((p1, 1), (p2, 2), (p3, 3))]
    return claripy.And(*{
        0: fresh,
        1: [lead(p1, 1), claripy.Not(lead(p2, 1)), claripy.Not(lead(p3, 2))],
        2: [lead(p2, 2), pair(p2, p1), claripy.Not(lead(p3, 1))],
        3: [lead(p3, 3), pair(p3, p2), within(p1, T)]}[j])

def local_ok(p3, p2, p1, b):
    """Judges byte b from the three bytes before it."""
    must = claripy.Or(lead(p1, 1), lead(p2, 2), lead(p3, 3))
    return claripy.And(b != 0, within(b, T) == must, claripy.Or(claripy.Not(lead(p1, 1)), pair(p1, b)))

def lemmas():
    """(description, claim that must have no counterexample). Together, by induction on the
    position: if local_ok holds for every byte before t, then for some j <= 3 the first t-j
    bytes split into characters and pending(j) describes the rest."""
    p3, p2, p1, b = (claripy.BVS(x, 8, explicit_name=True) for x in ("p3", "p2", "p1", "b"))
    z = claripy.BVV(BEFORE, 8); last = [p3, p2, p1, b]
    yield "start of buffer counts as after an ASCII character", pending(0, z, z, z)
    for j in range(4):
        goes_on = pending(j + 1, p2, p1, b) if j < 3 else claripy.false()
        done = claripy.And(is_char(last[3 - j:]), pending(0, p2, p1, b))
        yield f"step from pending {j}", claripy.Or(
            claripy.Not(claripy.And(pending(j, p3, p2, p1), local_ok(p3, p2, p1, b))), goes_on, done)
    xs = [claripy.BVS(f"x{k}", 8, explicit_name=True) for k in range(4)]
    for L in range(1, 5):
        yield f"nothing is pending after a character of {L}", claripy.Or(
            claripy.Not(claripy.And(pending(0, p3, p2, p1), is_char(xs[:L]))), pending(0, *([p3, p2, p1] + xs[:L])[-3:]))

TRAPS = ["00", "c3 a9 00", "e2 82 00", "c0 af", "c1 bf", "e0 80 af", "e0 9f bf", "ed a0 80", "ed bf bf", "f0 80 80 af", "f0 8f bf bf", "f4 90 80 80",
         "f5 80 80 80", "ff", "80", "bf", "c2", "c2 41", "e1 80", "e1 80 41", "f1 80 80", "f1 80 80 41", "c2 80 80",
         "e1 80 80 80", "f1 80 80 80 80", "d7 90", "e2 82 ac", "ed 9f bf", "ee 80 80", "f0 90 80 80", "f4 8f bf bf"]
