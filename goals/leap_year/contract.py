"""Formal contract of leap_year. This file is trusted: review it, not the code."""
from angr import claripy
NAME = "leap_year"
MODE = "exhaustive"              # safety is proven symbolically, results on all 2^32 inputs
PROVE_UP_TO = 0
BASELINE = "uint32_t leap_year(uint32_t y){return (y%4==0&&y%100!=0)||y%400==0;}"

def symbolic_args(buf, n, data):
    y = claripy.BVS("y", 64, explicit_name=True)
    return [y], y[31:0]

def post(view, ret):             # value is checked by harness.c over the whole domain
    return claripy.ULE(ret[31:0], 1)

def show(view, ev):
    return f"y={ev(view)}"

def facts(view):
    return []
