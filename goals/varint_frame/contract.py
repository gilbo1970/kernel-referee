"""Formal contract of varint_frame. This file is trusted: review it, not the code.

fits() and STATUS say what a value is and what the three answers mean. Everything else is derived
from them: the answer is the end of the longest prefix that splits into values, together with what
is wrong with the next one. Nothing is decoded, so no byte's digits matter except
those of a 10th byte.
"""
from angr import claripy
NAME = "varint_frame"
MODE = "inductive"               # proven for every length, see inductive.py
PROVE_UP_TO = 0
BASELINE_FILE = "baseline.c"
LONGEST = 10                     # bytes of the longest value
MAX_LEN = 1 << 61                # so that the offset leaves two bits free
OK, OVERFLOW, TRUNCATED = 0, 2, 3        # result = status << 62 | offset

more = lambda b: claripy.UGE(b, 0x80)    # another byte follows

def is_value(bs):
    """The bytes bs are exactly one value of at most 64 bits: 9 bytes hold 63 bits, so a 10th may only be 0 or 1.
    Decision: padding is allowed (80 00 is a valid 0), as in Protocol Buffers. NOT a check for canonical encoding."""
    return claripy.And(*[more(b) for b in bs[:-1]], claripy.ULE(bs[-1], 1) if len(bs) == LONGEST else claripy.Not(more(bs[-1])))

def explains(status, rest, left):
    """status is right for a buffer with `left` more bytes, the first ones being rest[0..9].
    Decision: the offset of an error is where the offending value starts."""
    has = lambda k: claripy.UGE(left, k)
    return claripy.And(
        (status == OK) == (left == 0),
        status != 1,
        (status == OVERFLOW) == claripy.And(has(LONGEST), *map(more, rest[:LONGEST - 1]), claripy.UGT(rest[LONGEST - 1], 1)),
        (status == TRUNCATED) == claripy.And(left != 0, claripy.ULT(left, LONGEST), *[claripy.Or(claripy.Not(has(k + 1)), more(rest[k])) for k in range(LONGEST - 1)]))

def unpack(ret):
    return ret[63:62], ret[61:0].zero_extend(2)

# ---- concrete length: used to search for counterexamples
def symbolic_args(buf, n, data):
    return [claripy.BVV(buf, 64), claripy.BVV(n, 64)], data

def post(data, ret):
    status, at = unpack(ret); n = len(data); zeros = [claripy.BVV(0, 8)] * LONGEST
    ok = [claripy.true()]
    for k in range(1, n + 1):
        ok.append(claripy.Or(*[claripy.And(ok[k - L], is_value(data[k - L:k])) for L in range(1, min(k, LONGEST) + 1)]))
    return claripy.Or(*[claripy.And(at == k, ok[k], explains(status, (data[k:] + zeros)[:LONGEST], claripy.BVV(n - k, 64))) for k in range(n + 1)])

def show(data, ev):
    return f"len={len(data)} buf={bytes(ev(b) for b in data).hex(' ')}"

def facts(view):
    return []

# ---- unbounded proof: a local form, proven equivalent to the definitions above by lemmas()
HISTORY = LONGEST                # bytes to look back: an unfinished value and the one before it

def pending(j, last):
    """The last j bytes belong to a value that is not finished; older ones are done."""
    if j >= LONGEST: return claripy.false()
    return claripy.And(*[more(b) for b in last[HISTORY - j:]], claripy.Not(more(last[HISTORY - j - 1])))

def local_ok(last, b):
    """Byte b is right, given the bytes before it."""
    out = claripy.false()                         # too many unfinished bytes
    for j in range(LONGEST - 1, -1, -1):          # j unfinished bytes before b
        fine = is_value(last[HISTORY - j:] + [b])
        out = claripy.If(pending(j, last), claripy.Or(fine, more(b)) if j < LONGEST - 1 else fine, out)
    return out

def lemmas():
    """(description, claim that must have no counterexample). By induction on the position: if
    local_ok holds for every byte before t, then for one j <= 9 the first t-j bytes split into
    values and pending(j) describes the rest."""
    last = [claripy.BVS(f"p{k}", 8, explicit_name=True) for k in range(HISTORY, 0, -1)]
    b = claripy.BVS("b", 8, explicit_name=True); then = last[1:] + [b]
    yield "the start of the buffer counts as after a finished value", pending(0, [claripy.BVV(0, 8)] * HISTORY)
    for j in range(LONGEST):
        goes_on = pending(j + 1, then)
        done = claripy.And(is_value(last[HISTORY - j:] + [b]), pending(0, then))
        yield f"step from pending {j}", claripy.Or(claripy.Not(claripy.And(pending(j, last), local_ok(last, b))), goes_on, done)

FILL = 0x01
TRAPS = ["80", "80 00", "ff 01", "80 80", "80 80 00", "ff ff ff ff ff ff ff ff ff 01", "ff ff ff ff ff ff ff ff ff 02", "80 80 80 80 80 80 80 80 80 00",
         "80 80 80 80 80 80 80 80 80 80", "80 80 80 80 80 80 80 80 80 81 00", "80 80 80 80 80 80 80 80 80", "7f", "ff 7f", "81 01"]
