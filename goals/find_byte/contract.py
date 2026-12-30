"""Formal contract of find_byte. This file is trusted: review it, not the code."""
from angr import claripy
NAME = "find_byte"
MODE = "bounded"                 # proven for every length 0..PROVE_UP_TO
PROVE_UP_TO = 160
BASELINE = "size_t find_byte(const uint8_t*b,size_t n,uint8_t c){size_t i=0;for(;i<n;i++)if(b[i]==c)break;return i;}"

def symbolic_args(buf, n, data):
    c = claripy.BVS("c", 64, explicit_name=True)      # garbage above bit 7
    return [claripy.BVV(buf, 64), claripy.BVV(n, 64), c], (data, c[7:0])

def post(view, ret):
    data, c = view
    want = claripy.BVV(len(data), 64)
    for i in reversed(range(len(data))):
        want = claripy.If(data[i] == c, claripy.BVV(i, 64), want)
    return ret == want

def show(view, ev):
    data, c = view
    return f"n={len(data)} c={ev(c)} buf={bytes(ev(b) for b in data).hex()}"

def facts(view):                 # hints for the solver; never trusted, always proven
    data, c = view
    return [b != c for b in data]
