"""Does the verifier catch bugs? Break a proven candidate in small random ways and
compare the verdict with heavy native testing. A mutant the verifier accepts but
testing breaks is a hole in the verifier.  mutate.py GOAL FILE COUNT [SEED]
--tables: flip bits in the constant tables of the built library, not in the source.
--proof-only: no search for a counterexample before the proof, so that the proof alone has to refuse."""
import random, re, sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import referee
flags = {a for a in sys.argv[1:] if a.startswith("--")}; args = [a for a in sys.argv[1:] if a not in flags]
goal, src, count = args[0], Path(args[1]), int(args[2])
R = random.Random(int(args[3]) if len(args) > 3 else 1)
work = referee.ROOT / "runs" / "mutants" / goal; work.mkdir(parents=True, exist_ok=True)
exe = referee.harness(goal, work); lines = src.read_text().splitlines()
SWAP = {"jbe": "jb", "jb": "jbe", "ja": "jae", "jae": "ja", "je": "jne", "jne": "je", "jnz": "jz", "jz": "jnz",
        "orq": "xorq", "orl": "andl", "sete": "setne", "shlxl": "shrxl", "tzcntl": "lzcntl", "vpor": "vpand", "vpand": "vpor", "vpxor": "vpor", "jbe": "jb", "jge": "jg", "jmp": None}
C_SWAP = [("<", "<="), ("<=", "<"), (">", ">="), (">=", ">"), ("==", "!="), ("&&", "||"), ("||", "&&"), ("+=", "-="), ("+", "-"), ("-", "+"), ("&", "|"), ("|", "&"),
          ("_or_", "_and_"), ("_and_", "_or_"), ("adds", "subs"), ("subs", "adds"), ("max", "min"), ("cmpgt", "cmpeq"), ("break;", ";"), ("continue;", ";")]
def c_mutant(i):
    """One small mistake in the C source: an operator, a constant off by one, a wrong intrinsic or a lost statement."""
    start = max([k for k, l in enumerate(lines) if l.startswith("#include")], default=-1)
    while True:
        k = R.randrange(start + 1, len(lines))
        if lines[k].lstrip().startswith(("/*", "* ", "*/")): continue        # a comment
        code, *rest = lines[k].split("//", 1); spots = []
        for a, b in C_SWAP:
            for m in re.finditer(rf"(?<![<>=!&|+\-*/]){re.escape(a)}(?![<>=&|+\-])" if not a[0].isalpha() and a[0] != "_" else re.escape(a), code): spots.append((m.start(), a, b))
        for m in re.finditer(r"(?<![\w.])\d+(?![\w.])", code): spots += [(m.start(), m[0], str(int(m[0]) + d)) for d in (-1, 1) if int(m[0]) + d >= 0] * 2
        m = re.match(r"\s+(\w+ (?:[+|&-]?= |--|\+\+)[^;{}]*;|i(?:\+\+|--);)", code)
        if m: spots.append((m.start(1), m[1], ";"))
        if not spots: continue
        at, a, b = R.choice(spots); new = code[:at] + b + code[at + len(a):]
        f = work / f"m{i}.c"; f.write_text("\n".join([*lines[:k], new, *lines[k + 1:]]) + "\n")
        return f, f"line {k+1}: {a} -> {b} in {code.strip()[:90]}"
def mutant(i):
    out = list(lines)
    while True:
        k = R.randrange(len(out))
        if out[k].startswith("    .byte"):            # flip one bit of a lookup table
            row = out[k].split()[1].split(","); j = R.randrange(len(row)); row[j] = str(int(row[j]) ^ 1 << R.randrange(8))
            out[k] = "    .byte " + ",".join(row)
            f = work / f"m{i}.s"; f.write_text("\n".join(out) + "\n")
            return f, f"line {k+1}: table entry {j} becomes {row[j]}"
        m = re.match(r"(\s+)([a-z]\w*)(\s.*)", out[k])
        if not m or not R.random() < .9: continue
        op, rest = m[2], m[3]; num = re.search(r"(?<![\w%.])-?\d+(?![\w%])", rest)
        if SWAP.get(op): out[k] = m[1] + SWAP[op] + rest
        elif num: v = int(num[0]); out[k] = m[1] + op + rest[:num.start()] + str(v + R.choice([-1, 1])) + rest[num.end():]
        elif op.startswith("vz") or op in ("andl", "addq", "subq", "vpcmpeqb"): out[k] = "    nop"
        else: continue
        f = work / f"m{i}.s"; f.write_text("\n".join(out) + "\n")
        return f, f"line {k+1}: {lines[k].split('#')[0].strip()} -> {out[k].split('#')[0].strip()}"
def table_mutants():
    """The library itself with one bit of its constants changed. Works for compiled C as well."""
    lib, err = referee.build(src, work / "whole", "x86_64", referee.contract_info(goal)["name"])
    if not lib: sys.exit(err)
    rows = [l.split() for l in referee.sh(["objdump", "-h", lib]).stdout.splitlines()]
    size, at = next((int(x[2], 16), int(x[5], 16)) for x in rows if len(x) > 5 and x[1] == ".rodata"); raw = Path(lib).read_bytes()
    for i, (k, bit) in enumerate(R.sample([(k, b) for k in range(size) for b in range(8)], min(count, 8 * size))):
        f = work / f"t{i}.so"; f.write_bytes(raw[:at + k] + bytes([raw[at + k] ^ 1 << bit]) + raw[at + k + 1:])
        yield f, f"constants: byte {k} bit {bit} flipped"
todo, known = [], set()
if "--tables" in flags: todo = list(table_mutants()); count = 0
for _ in range(50 * count):             # small sources repeat themselves: every mutant only once
    f, what = (c_mutant if src.suffix == ".c" else mutant)(len(todo))
    if f.read_text() not in known: known.add(f.read_text()); todo.append((f, what))
    if len(todo) == count: break
info = referee.contract_info(goal)
if info["mode"] == "exhaustive": sys.exit(f"{goal}: the proof covers safety only, results are checked on every input. Nothing to compare here.")
if "--only-write" in flags: print("\n".join(f"{f.name}\t{w}" for f, w in todo)); sys.exit()
def verdict(job):
    f, what = job
    lib, err = (f, "") if f.suffix == ".so" else referee.build(f, work / f.stem, "x86_64", info["name"])
    if not lib: return what, None, err, None
    ns = ["0"] if info["mode"] != "bounded" else ["0", "1", "2", "3", "4", "5", "7", "8", "12", "15", "16", "17", "24", "31", "32:3", "33", "64:5", "95",
          "127", "128", "129:9", "150:7", "160", "160:31"]
    r = referee.sh([referee.PY, referee.ROOT / "verifier.py", referee.ROOT / "goals" / goal, lib, "x86_64", *ns, *["--triaged"] * ("--proof-only" in flags)], 1500)
    rows = referee.parse_rows(r.stdout)
    bad = next((x for x in rows if x["kind"] != "proven"), None)
    if bad: kind, why = bad["kind"], bad["reason"]
    elif len(rows) == len(ns): kind, why = "proven", ""
    else: kind, why = "engine", f"{len(rows)}/{len(ns)} cases, exit {r.returncode} {r.stderr.strip()[-200:]}"
    t = referee.sh([exe, "test", lib], 60)      # own process: a crash or an endless loop is a failure
    return what, kind, why, t.returncode == 0
holes = broken = 0; n = {}
# An inductive proof already uses every core, so only a second one runs beside it.
with ThreadPoolExecutor(2 if info["mode"] == "inductive" else referee.JOBS) as ex:
    for job in as_completed([ex.submit(verdict, t) for t in todo]):
        what, kind, why, native = job.result()
        key = (kind or "does not build") + ("" if native is None else ", tests pass" if native else ", tests fail")
        n[key] = n.get(key, 0) + 1
        holes += kind == "proven" and not native
        broken += kind == "engine"
        if kind in ("proven", "engine", "unsupported") or native: print(f"{key:<26}{what}   {why[:110]}", flush=True)
        else: print(f"{key:<26}{what}", flush=True)
print(n, "HOLES:", holes, "TOOL FAILURES:", broken); sys.exit(1 if holes else 2 if broken else 0)
