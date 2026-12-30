#!/usr/bin/env python3
"""kernel-referee: proves, measures and chooses between competing implementations of a small
function. Goal and contract -> candidates -> machine code -> proof -> measurement -> selection.

  referee.py run GOAL [--gens N] [--planner CMD --planner-cost USD]
                                               run generations (existing files are reused)
  referee.py decide GOAL NAME [--why TEXT]         answer the open question of the last run
  referee.py approve                               accept changed rule files, after testing the tools
  referee.py selftest                              the known-bad controls must all be rejected

The planner is any command that reads a prompt on stdin and prints JSON:
  {"candidates":[{"name":"A","kind":"c"|"ll"|"s","rationale":"...","code":"..."}]}
Without --planner, candidates are read from runs/GOAL/genN/.
Exit codes: 0 done, 1 cannot run, 2 a tool failed, 3 a decision is needed, 4 a rule file changed.
"""
import argparse, hashlib, json, math, os, re, shutil, statistics, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import attention, lock, policy

ROOT = Path(__file__).resolve().parent
PY = os.environ.get("REFEREE_PYTHON", sys.executable)
JOBS = os.cpu_count() or 4
TARGET = {"x86_64": ["--target=x86_64-linux-gnu", "-march=x86-64-v3"],
          "aarch64": ["--target=aarch64-linux-gnu"]}
CODE = (".c", ".ll", ".s")
# C is compiled without jump tables (the verifier follows only direct jumps) and without code the compiler adds for its own purposes.
FLAGS = ["-O3", "-fPIC", "-Wno-override-module"]
C_FLAGS = ["-fno-jump-tables", "-fno-stack-protector", "-fcf-protection=none", "-w"]
PROFILE = "clang -O3 x86-64-v3"      # what C is built with. A proof holds for the binary, so also only for this
ALLOWED = re.compile(r"\.(text|rodata)(\..*)?$")
BUDGET = None              # set by run()

def sh(cmd, timeout=600):
    try:
        return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timeout")

def contract_info(goal):
    text = (ROOT / "goals" / goal / "contract.py").read_text()
    get = lambda k: re.search(rf"^{k}\s*=\s*(\"(.*?)\"|\d+)", text, re.M)
    line, file = get("BASELINE"), get("BASELINE_FILE")
    return dict(name=get("NAME")[2], mode=get("MODE")[2], upto=int(get("PROVE_UP_TO")[1]),
                baseline=line[2] if line else (ROOT / "goals" / goal / file[2]).read_text())

def sections(b):
    """(name, type, flags) of the non-empty sections of an ELF64 object, except notes and unwind data."""
    off, = struct.unpack_from("<Q", b, 40); size, num, stri = struct.unpack_from("<HHH", b, 58)
    hs = [struct.unpack_from("<IIQQQQ", b, off + i * size) for i in range(num)]
    text = lambda o: b[hs[stri][4] + o:].split(b"\0", 1)[0].decode(errors="replace")
    return [(text(h[0]), h[1], h[2]) for h in hs if h[5] and h[1] != 7 and text(h[0]) != ".eh_frame"]

def build(src, out, arch, symbol):
    """Assemble and link. Refuse anything that could run or call other code on load."""
    obj, lib = Path(f"{out}.o"), Path(f"{out}.so")
    r = sh(["clang", *TARGET[arch], *FLAGS, *(C_FLAGS if Path(src).suffix == ".c" else []), "-c", src, "-o", obj])
    if r.returncode:
        return None, "does not compile: " + r.stderr.strip()[:400]
    nm = sh(["llvm-nm", "--undefined-only", obj]).stdout.split()
    if nm:
        return None, "calls outside code: " + " ".join(nm)
    own = sh(["llvm-nm", "--defined-only", obj]).stdout.splitlines()
    for kind, name in (l.split()[-2:] for l in own):       # these run on load, before any sealing
        if kind in "iI" or name in ("_init", "_fini"):
            return None, f"would run on load: {name}"
    if symbol not in {l.split()[-1] for l in own}: return None, f"does not define {symbol}"
    for name, kind, flags in sections(obj.read_bytes()):
        if flags & 2 and not (ALLOWED.match(name) and kind == 1 and not flags & 1):
            return None, f"forbidden section {name}"
    r = sh(["ld.lld", "-shared", "-Bsymbolic", "--gc-sections", "-u", symbol, obj, "-o", lib])
    return (lib, None) if r.returncode == 0 else (None, "link: " + r.stderr[:300])

def parse_rows(text):
    """Verifier output, one JSON object per line. A line cut off by a kill is dropped, so
    its case counts as unanswered and can never pass as proven."""
    rows = []
    for line in text.splitlines():
        try: r = json.loads(line)
        except json.JSONDecodeError: continue
        if isinstance(r, dict) and {"n", "skew", "kind"} <= r.keys(): rows.append(r)
    return rows

def cached(f):
    """Reuse a verdict only if the binary, the contract and the checking code are identical."""
    def g(goal, lib, *a):
        key = a if f.__name__ == "prove" else ()          # the harness path does not matter
        h = hashlib.sha256(repr((f.__name__, key)).encode())
        d = ROOT / "goals" / goal
        checker = [ROOT / "verifier.py", d / "contract.py"] + \
            [ROOT / f for f in ("inductive.py", "marks.py", "states.py", "trace.c")] * (contract_info(goal)["mode"] == "inductive") if f.__name__ == "prove" \
            else [ROOT / "harness.h", d / "harness.c"]
        for p in (lib, *checker):
            h.update(hashlib.sha256(p.read_bytes()).digest())
        c = ROOT / "runs" / "cache" / h.hexdigest()
        if c.exists(): return tuple(json.loads(c.read_text()))
        r = f(goal, lib, *a)
        if r[0] not in ("engine", "budget"):   # never remember a failure of the tools or a cut-off
            c.parent.mkdir(parents=True, exist_ok=True); c.write_text(json.dumps(r))
        return r
    return g

@cached
def prove(goal, lib, arch, upto, triaged=False):
    """Every length 0..upto at one alignment each, plus the longest at 32 alignments,
    spread over the cores. Any failure stops the rest."""
    limit = BUDGET.proof_seconds() if BUDGET else None
    if limit is not None and limit <= 0: return "budget", "no proof time left"
    t0 = time.time()
    jobs = [(n, 13 * n % 64) for n in range(upto, -1, -1)]
    if upto: jobs += [(upto, s) for s in range(32) if s != 13 * upto % 64]
    logs = [tempfile.TemporaryFile("w+") for _ in range(min(JOBS, len(jobs)))]
    procs = [subprocess.Popen([PY, ROOT / "verifier.py", ROOT / "goals" / goal, lib, arch,
                               *(f"{n}:{s}" for n, s in jobs[i::len(logs)]),
                               *["--triaged"] * triaged],
                              stdout=subprocess.PIPE, stderr=log, text=True)
             for i, log in enumerate(logs)]
    late = threading.Event()
    def cut_off():
        late.set()
        for q in procs: q.terminate()
    timer = threading.Timer(limit or 0, cut_off)
    if limit: timer.start()
    def watch(p):
        rows = []
        for line in p.stdout:
            rows += parse_rows(line)
            if rows and rows[-1]["kind"] != "proven":
                for q in procs: q.terminate()
        p.wait()
        return rows
    with ThreadPoolExecutor(len(procs)) as ex:
        rows = [r for rs in ex.map(watch, procs) for r in rs]
    timer.cancel()
    if BUDGET: BUDGET.proof += time.time() - t0
    def stderr_tail():
        out = []
        for p, log in zip(procs, logs):
            log.seek(0); text = log.read().strip()
            log.close(); p.stdout.close()
            if text: out.append(f"exit {p.returncode}: {text.splitlines()[-1][:300]}")
        return "; ".join(sorted(set(out))) or f"exit codes {[p.returncode for p in procs]}"
    # A counterexample settles the matter; then an engine failure outranks "cannot decide".
    errors = stderr_tail()
    for kind in ("violation", "engine", "unsupported"):
        bad = [r for r in rows if r["kind"] == kind]
        if bad:
            why = min(bad, key=lambda r: r["n"])["reason"]
            return kind, why + (f" ({errors})" if kind == "engine" else "")
    if sorted((r["n"], r["skew"]) for r in rows) != sorted(jobs):
        if late.is_set(): return "budget", f"proof cut off after {limit:.0f}s"
        return "engine", f"verifier answered {len(rows)} of {len(jobs)} cases ({errors})"
    if contract_info(goal)["mode"] == "inductive":
        r = rows[0]; return "proven", f"every length, {r['paths']} paths, {r['steps']} steps, {r['secs']}s"
    return "proven", f"{len(rows)} cases, {sum(r['paths'] for r in rows)} paths"

QEMU = ["qemu-aarch64", "-L", "/usr/aarch64-linux-gnu"]

def harness(goal, work, arch="x86_64"):
    exe = work / f"harness.{arch}"
    cross = [] if arch == "x86_64" else ["-isystem", "/usr/aarch64-linux-gnu/include", "-fuse-ld=lld"]
    r = sh(["clang", *TARGET[arch], *cross, "-O2", ROOT / "goals" / goal / "harness.c",
            "-o", exe, "-ldl", "-lpthread"])
    if r.returncode: sys.exit(r.stderr)
    return exe

@cached
def native_test(goal, lib, exe, *emulator):
    r = sh([*emulator, exe, "test", lib], timeout=600)
    if r.returncode == 0: return "passed", ""
    if r.returncode in (124, 3):       # timed out, or could not load the library
        return "engine", f"test harness: {r.stderr.strip()[:300]}"
    return "failed", r.stdout.strip() or f"crashed, exit {r.returncode}"

def triage(goal, lib, exe):
    """Seconds instead of minutes: hot edge cases, run natively in a process that can only
    print and exit. It may reject. Passing means nothing except that the proof is worth its
    price. Returns the reason for a rejection, or None."""
    r = sh([exe, "triage", lib], timeout=10)
    if r.returncode in (0, 3, 124): return None        # passed, or no verdict: go to the proof
    if r.returncode == -31: return "made a system call"
    return r.stdout.strip() or f"crashed, signal {-r.returncode}"

# candidate status: verified; rejected (shown to be wrong); unproven (the verifier cannot
# decide); skipped (no proof was worth it or paid for); error (the tools failed, says nothing
# about the candidate). Only verified candidates can be selected.
STATUS = {"budget": "skipped", "violation": "rejected", "failed": "rejected", "unsupported": "unproven", "engine": "error"}

def check(goal, lib, arch, upto, exe, *emulator, triaged=False):
    """Proof, then the full tests on the bare processor or in the emulator."""
    kind, why = prove(goal, lib, arch, upto, *([True] if triaged else []))
    if kind != "proven": return STATUS[kind], "proof", why
    if exe:
        kind, bad = native_test(goal, lib, exe, *emulator)
        if kind != "passed": return STATUS[kind], "test", bad
    return "verified", "done", why

def screen(goal, src, work, exe):
    """The cheap stage: build and triage. Status "waiting" means worth a proof."""
    t = time.time()
    lib, err = build(src, work / f"{src.stem}.x86_64", "x86_64", contract_info(goal)["name"])
    res = dict(name=src.stem, status="rejected", stage="build", reason=err)
    if lib:
        why = triage(goal, lib, exe)
        res = dict(res, stage="triage", reason=why) if why else dict(name=src.stem, status="waiting", lib=str(lib))
    return dict(res, triage_secs=round(time.time() - t, 2))

def deepen(goal, src, work, exe, res):
    """The expensive stage, for a candidate that passed the screen."""
    t, info = time.time(), contract_info(goal)
    status, stage, why = check(goal, Path(res["lib"]), "x86_64", info["upto"], exe, triaged=True)
    res = dict(res, status=status, stage=stage, **({"proof": why} if status == "verified" else {"reason": why}))
    if status == "verified" and src.suffix == ".ll": res["arm64"] = arm64(goal, src, work, info)
    return dict(res, secs=round(time.time() - t, 1))

def evaluate(goal, src, work, exe):
    res = screen(goal, src, work, exe)
    return deepen(goal, src, work, exe, res) if res["status"] == "waiting" else res

def arm64(goal, src, work, info):
    lib, err = build(src, work / f"{src.stem}.aarch64", "aarch64", info["name"])
    if not lib: return dict(status="rejected", reason=err)
    exe = harness(goal, work, "aarch64") if shutil.which(QEMU[0]) else None
    status, stage, why = check(goal, lib, "aarch64", info["upto"], exe, *QEMU)
    return dict(status=status, stage=stage, reason=why, ran="qemu" if exe else "not run")

def measure_once(exe, entries, mode="bench"):
    r = sh([exe, mode, *entries.values()])
    if r.returncode: sys.exit(f"benchmark failed, exit {r.returncode}: {r.stderr[:300]}")
    raw = json.loads(r.stdout)
    back = {str(v): k for k, v in entries.items()}
    return {back.get(k, k): v for k, v in raw.items()}

def measure(exe, entries, tries=6, mode="bench"):
    """Measure until two runs in a row agree within 10% on the first entry, the reference.
    A shared machine sometimes slows down for a while, and that can swap close candidates."""
    first = next(iter(entries)); last = measure_once(exe, entries, mode)
    for _ in range(tries - 1):
        now = measure_once(exe, entries, mode)
        if all(abs(now[first][w][0] / last[first][w][0] - 1) < 0.1 for w in now[first]): return now
        last = now
    print("warning: timings did not settle, treat them with care", file=sys.stderr)
    return last

def scored(times):                 # "(x)" is only shown, "[x]" is held out from the planner
    return [w for w in times if w[0] not in "(["]

def scorer(weights):
    """Weighted geometric mean of the ticks over the scored workloads. Divide by the score of a reference."""
    def score(t):
        ws = {w: weights.get(w, 1) for w in scored(t)}
        return math.exp(sum(k * math.log(t[w][0]) for w, k in ws.items()) / sum(ws.values()))
    return score

def references(goal, work):
    """Established libraries for the same job. They are measured and must pass the same
    tests, but never compete."""
    script = ROOT / "goals" / goal / "refs" / "build.sh"
    if not script.exists(): return {}
    out = work / "refs"; out.mkdir(exist_ok=True)
    if not list(out.glob("*.so")):
        r = sh(["sh", script, out])
        if r.returncode: print("no reference libraries:", r.stderr[-300:], file=sys.stderr); return {}
    return {p.stem: p for p in sorted(out.glob("*.so"))}

def prompt(goal, gen, history, rules, sources={}):
    p = [(ROOT / "goals" / goal / "goal.md").read_text(),
         f"# Task\nGeneration {gen}. Propose 3 competing implementations that differ in algorithm, "
         "as C (kind c, compiled with clang 18 -O3 -march=x86-64-v3, intrinsics allowed), LLVM 18 IR (kind ll) or "
         "x86-64 GNU assembly (kind s). One exported function, no calls to other libraries, "
         "no writable data, no data-dependent addresses, no AVX-512. A separate verifier proves the "
         "machine code; lower score is better (time relative to clang -O3).",
         *([(ROOT / "inductive.py").read_text().split('"""')[1]] if contract_info(goal)["mode"] == "inductive" else []),
         'Reply with JSON only: {"candidates":[{"name":"","kind":"c","rationale":"","code":""}]}']
    if contract_info(goal)["mode"] == "inductive":
        p.append("# Style\nPrefer C. The loops of compiled code are found and marked automatically, and the machine code is what gets "
                 "proven. What the verifier can follow:\n"
                 "- one index i of type size_t that says how far the input was checked; it moves only over checked bytes\n"
                 "- reads at i plus a constant; no writes except to local variables, no arrays indexed by data, no function pointers\n"
                 "- a last block that overlaps the previous one goes in a static noinline function with the new index as a parameter\n"
                 "- code that finishes byte by byte also goes in one static noinline function\n"
                 "- a loop over the bytes of one value needs a fixed upper limit of rounds\n"
                 "In assembly every loop head needs a cut_ label, as described above.")
    if history:
        shown = json.loads(json.dumps(history))
        for h in shown:                                   # held-out workloads stay hidden
            h.pop("decision", None)
            h["ticks_median_q1_q3"] = {k: {w: t for w, t in v.items() if w[0] != "["} for k, v in h["ticks_median_q1_q3"].items()}
        p.append("# Measured results so far\n" + json.dumps(shown, indent=1))
        a = history[-1].get("attention")
        if a and a["focus"]: p.append(f"# Attention\nThe current best is weakest on '{a['focus']}'. Aim this generation there, "
                       f"and do not lose more than {rules['max_loss_pct']}% on any other workload"
                       + "".join(f", {p}% on '{w}'" for w, p in rules["protected"].items() if w[0] != "[") + ".\n" + json.dumps(a["gaps"], indent=1))
        best = history[-1].get("best_source")
        if best: p.append("# Source of the current best\n" + Path(ROOT / best).read_text())
        for c in history[-1]["candidates"]:               # what to repair
            if c["status"] in ("rejected", "unproven") and c["name"] in sources:
                p.append(f"# {c['name']} was {c['status']}: {c.get('reason')}\n" + (ROOT / sources[c["name"]]).read_text()[:6000])
    return "\n\n".join(p)

def ask(cmd, text, d, timeout=1800):
    """Run the planner where it cannot reach this folder. It gets the prompt and nothing else."""
    if lock.abi() < 3: sys.exit("cannot confine the planner: Landlock version 3 (Linux 6.2 or newer) is required")
    with tempfile.TemporaryDirectory() as empty:
        try: r = subprocess.run([sys.executable, "-B", ROOT / "lock.py", ROOT, cmd], input=text, capture_output=True, text=True, timeout=timeout, cwd=empty)
        except subprocess.TimeoutExpired: sys.exit(f"planner gave no answer in {timeout:.0f}s")
    if r.returncode: sys.exit(f"planner failed: {r.stderr[:500]}")
    m = re.search(r"\{.*\}", r.stdout, re.S)
    if not m: sys.exit("planner returned no JSON")
    for c in json.loads(m[0])["candidates"]:
        name = re.sub(r"\W", "_", c["name"])[:40]
        if f".{c['kind']}" not in CODE: continue
        mark = {"ll": ";", "s": "#", "c": "//"}[c["kind"]]
        head = "".join(f"{mark} {l}\n" for l in c.get("rationale", "").splitlines())
        (d / f"{name}.{c['kind']}").write_text(head + c["code"] + "\n")

def untouched(truth):
    diff = lock.changes(truth, lock.hashes())
    if diff:
        print("RULE FILES CHANGED DURING THE RUN, nothing was selected:\n  " + "\n  ".join(diff), file=sys.stderr); sys.exit(4)

def ask_person(goal, best, trades):
    print(f"\nDECISION NEEDED: keep {best}, or accept a loss somewhere for a better total?")
    for t in trades:
        print(f"  {t['name']}: total {t['gain_pct']}% faster, but slower on "
              + ", ".join(f"{w} {p}%" for w, p in t["losses"].items()))
        print("     all changes, minus is faster: " + ", ".join(f"{w} {p:+}%" for w, p in t["change_pct"].items()))
    print(f"Answer with: referee.py decide {goal} NAME --why \"...\"    then run again. Until then {best} stays selected.")

def certificate(goal, name, source, proof):
    """What the proof of the selected binary covers, and what it does not."""
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    return dict(goal=goal, selected=name, source=source, source_sha256=sha(ROOT / source), binary_sha256=sha(ROOT / "out" / f"{goal}.so"),
                contract_sha256=sha(ROOT / "goals" / goal / "contract.py"), proof=proof, profile=PROFILE,
                compiler=sh(["clang", "--version"]).stdout.splitlines()[0],
                scope="The proof holds for exactly this binary. The same source built by another compiler, version or flag is "
                      "another binary. It has no proof until the verifier has proven that one, and it may be unproven there although it is right.")

def run(goal, gens, planner, prove_all=False, price=None):
    global BUDGET
    truth = lock.hashes(); diff = lock.changes(lock.locked(), truth)
    if diff:
        print("rule files differ from truth.lock. Review them, then: referee.py approve\n  " + "\n  ".join(diff), file=sys.stderr); sys.exit(4)
    base = ROOT / "runs" / goal; work = base / "build"; work.mkdir(parents=True, exist_ok=True)
    rules = policy.load(ROOT / "goals" / goal / "policy.json", PROFILE)
    BUDGET, value, tie = policy.Budget(rules["budget"]), scorer(rules["weights"]), 1 - rules["min_gain_pct"] / 100
    info, exe = contract_info(goal), harness(goal, work)
    ref_c = work / "baseline.c"
    ref_c.write_text("#include <stdint.h>\n#include <stddef.h>\n" + info["baseline"] + "\n")
    ref = work / "baseline.so"
    r = sh(["clang", "-O3", "-march=x86-64-v3", "-fPIC", "-shared", ref_c, "-o", ref])
    if r.returncode: sys.exit(r.stderr)
    refs = references(goal, work)
    for name, lib in {"clang -O3": ref, **refs}.items():
        kind, why = native_test(goal, lib, exe)
        if kind != "passed": sys.exit(f"reference {name} disagrees with the test oracle: {why}")
    libs = {"clang -O3": ref, **refs}
    history, pool, sources, best, trades, stop = [], {}, {}, None, [], None
    # What the last run selected is in use, so from its generation on, it is what others must beat.
    old = base / "results.json"; in_use = json.loads(old.read_text())[-1]["best"] if old.exists() else None
    for g in range(1, gens + 1):
        d = base / f"gen{g}"; d.mkdir(exist_ok=True); t0 = time.time()
        text = prompt(goal, g, history, rules, sources); (d / "prompt.md").write_text(text)
        files = lambda: sorted(f for f in d.iterdir() if f.suffix in CODE)
        stop = BUDGET.exhausted()
        if stop: break
        if not files() and planner:
            # Candidates that already exist are always judged. A new generation must be worth it.
            stop = ("a decision is needed first" if trades else policy.not_worth_it(history, rules)) or BUDGET.planner(price)
            if stop: break
            BUDGET.calls += 1; BUDGET.money += price
            ask(planner, text, d, timeout=max(1, 60 * (rules["budget"]["minutes"] - BUDGET.minutes())))
            untouched(truth)
        if not files():
            print(f"generation {g}: no candidates. Prompt is in {d/'prompt.md'}"); break
        rows, src = {}, {f.stem: f for f in files()}
        def show(e):
            print(f"gen{g} {e['name']:<22}{e['status']:<10}{e.get('reason') or e.get('proof') or 'would not win, proof skipped'}  "
                  f"[triage {e['triage_secs']}s, proof {e.get('secs', 0)}s]", flush=True)
        for n, f in src.items():
            rows[n] = screen(goal, f, work, exe)
            sources[n] = str(f.relative_to(ROOT))
        waiting = lambda: {n: e["lib"] for n, e in rows.items() if e["status"] == "waiting"}
        todo = waiting() if prove_all else {}
        while True:
            for n in todo:
                rows[n] = deepen(goal, src[n], work, exe, rows[n])
                if rows[n]["status"] == "verified": pool[n] = rows[n]["lib"]
            # Unproven code is timed only in the sealed process, and only to decide whether it
            # deserves a proof. The published numbers come from a run with proven code alone.
            w = waiting()
            if not w or BUDGET.exhausted(): break
            try: t = measure(exe, {**libs, **pool, **w}, mode="sealed-bench")
            except SystemExit:                       # one of them crashed: let the proof say which
                todo = w; continue
            useful = [k for k in w if (not best or value(t[k]) < value(t[best]) * tie) and not
                      any(all(t[p][x][0] <= t[k][x][0] * 1.03 for x in scored(t[k])) for p in pool)]
            if not useful: break
            todo = [min(useful, key=lambda k: value(t[k]))]
        for e in rows.values():
            e.pop("lib", None)
            if e["status"] == "waiting": e["status"] = "skipped"
            show(e)
        rows = list(rows.values())
        times = measure(exe, {**libs, **pool})
        scores = {k: round(value(v) / value(times["clang -O3"]), 3) for k, v in times.items()}
        runs = [measure_once(exe, {**libs, **pool}) for _ in range(7)] if pool else []
        before = list(pool)[:len(pool) - sum(e["status"] == "verified" for e in rows)]
        top = lambda names, r: min(value(r[k]) for k in names)
        gain = round(100 * (1 - statistics.median(top(pool, r) / top(before, r) for r in runs)), 1) if before else None
        if in_use in pool: best, in_use = in_use, None
        best, trades = policy.choose(runs, pool, best, rules, value)
        focus = None
        if best:
            focus = attention.controller(times, best, scored(times[best]), history[-1].get("attention") if history else None)
            focus["pareto_front"] = attention.pareto_front(times, pool, scored(times[best]))
        history.append(dict(generation=g, candidates=rows, ticks_median_q1_q3=times, scores=scores,
                            best=best, best_source=sources.get(best), attention=focus,
                            gain_pct=gain, minutes=round((time.time() - t0) / 60, 2), spent=BUDGET.spent(),
                            decision=dict(current=best, alternatives=[dict(t, source=sources[t["name"]]) for t in trades]) if trades else None))
        (base / "results.json").write_text(json.dumps(history, indent=1))
        for k in sorted(scores, key=scores.get):
            mark = "*" if k == best else "?" if k in [t["name"] for t in trades] else " "
            print(f"   {mark}{k:<22}{scores[k]:<8}" + "  ".join(f"{w}: {t[0]:.3g}" for w, t in times[k].items() if w[0] != "["))
        if best:
            t = history[-1]["attention"]
            print(f"   attention: {t['focus']} (" + ", ".join(f"{r['workload']} {r['gap']:.2f}" for r in t["gaps"]) + f")  front: {', '.join(t['pareto_front'])}")
    if stop: print(f"stopped before generation {g}: {stop}")
    print("spent:", ", ".join(f"{k} {v}" for k, v in BUDGET.spent().items()))
    errors = [f"{c['name']}: {c['reason']}" for h in history for c in h["candidates"] if c["status"] == "error"]
    untouched(truth)
    if best:
        out = ROOT / "out"; out.mkdir(exist_ok=True)
        (out / f"{goal}.so").write_bytes(Path(pool[best]).read_bytes())
        proof = next(c["proof"] for h in history for c in h["candidates"] if c["name"] == best and c["status"] == "verified")
        (out / f"{goal}.proof.json").write_text(json.dumps(certificate(goal, best, sources[best], proof), indent=1, ensure_ascii=False) + "\n")
        print(f"selected {best} -> out/{goal}.so, proven as built by {PROFILE}: see {goal}.proof.json")
    if errors:
        print("TOOL FAILURES, these candidates were not judged:\n  " + "\n  ".join(errors), file=sys.stderr); sys.exit(2)
    if trades: ask_person(goal, best, trades); sys.exit(3)

def decide(goal, choice, why):
    results = ROOT / "runs" / goal / "results.json"
    last = json.loads(results.read_text())[-1] if results.exists() else {}
    if not last.get("decision"): sys.exit("no open question for this goal")
    policy.record(ROOT / "goals" / goal / "policy.json", last["decision"], choice, why, PROFILE)
    print(f"saved in goals/{goal}/policy.json. Run again to apply it.")

def approve():
    """Accept changed rule files, but only if the tools still catch what they must catch."""
    now = lock.hashes(); diff = lock.changes(lock.locked(), now)
    if not diff: print("nothing changed"); return
    print("  " + "\n  ".join(diff), flush=True)
    steps = [["test_tools.py"], ["referee.py", "selftest"]]
    if any(f.endswith((": verifier.py", ": inductive.py", ": marks.py", ": states.py", ": trace.c", "contract.py")) for f in diff):    # the proof itself changed
        for goal in sorted(p.name for p in (ROOT / "goals").iterdir()):
            res = ROOT / "runs" / goal / "results.json"
            if res.exists() and contract_info(goal)["mode"] != "exhaustive":
                steps.append(["mutate.py", goal, json.loads(res.read_text())[0]["best_source"], "20"])
    def step(s):
        print("running", *s, flush=True); r = subprocess.run([sys.executable, *s], cwd=ROOT, capture_output=True, text=True)
        print("passed" if not r.returncode else "FAILED", *s, flush=True); return s, r
    # The steps share no files. The first two are mostly single-core and run together; mutate.py already fills every core by itself.
    for group in [steps[:2], *[[x] for x in steps[2:]]]:
        with ThreadPoolExecutor(len(group)) as ex: done = list(ex.map(step, group))
        for s, r in done:
            if r.returncode: sys.exit(f"NOT approved, {s[0]} failed:\n{(r.stdout + r.stderr)[-2000:]}")
    if lock.hashes() != now: sys.exit("NOT approved, files changed while testing")
    lock.LOCK.write_text(json.dumps(now, indent=1) + "\n"); print("approved")

def selftest():
    failed = 0
    for d in sorted((ROOT / "controls").iterdir()):
        work = ROOT / "runs" / "controls" / d.name; work.mkdir(parents=True, exist_ok=True)
        exe = harness(d.name, work)
        for f in sorted(d.iterdir()):
            e = evaluate(d.name, f, work, exe)
            good = e["status"] == "rejected"          # unproven or error is not a catch
            failed += not good
            print(f"{'ok  ' if good else 'FAIL'} {d.name}/{f.name:<22}{e['stage']}: {e.get('reason','ACCEPTED')[:170]}", flush=True)
    sys.exit(bool(failed))

if __name__ == "__main__":
    a = argparse.ArgumentParser(); s = a.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("run"); r.add_argument("goal"); r.add_argument("--gens", type=int, default=1); r.add_argument("--planner"); r.add_argument("--prove-all", action="store_true")
    r.add_argument("--planner-cost", type=float, metavar="USD", help="price of one call, 0 if free")
    q = s.add_parser("decide"); q.add_argument("goal"); q.add_argument("choice"); q.add_argument("--why", default="")
    s.add_parser("selftest"); s.add_parser("approve"); o = a.parse_args()
    if o.cmd == "run": run(o.goal, o.gens, o.planner, o.prove_all, o.planner_cost)
    elif o.cmd == "decide": decide(o.goal, o.choice, o.why)
    else: {"selftest": selftest, "approve": approve}[o.cmd]()
