"""Tests of the tools themselves: a failure of the machinery must be loud, must never
count as a proof, and must never be mistaken for a wrong candidate."""
import os, shutil, stat, sys, tempfile, time, unittest
from pathlib import Path
import referee, lock, policy

_tmp = tempfile.TemporaryDirectory()
LIB, _err = referee.build(referee.ROOT / "runs" / "leap_year" / "gen1" / "textbook.ll", Path(_tmp.name) / "leap_year", "x86_64", "leap_year")
assert LIB, _err
raw_prove = referee.prove.__closure__[0].cell_contents      # without the cache

class Tools(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()); self.py = referee.PY
    def tearDown(self):
        referee.PY = self.py; shutil.rmtree(self.dir)
    def fake_verifier(self, body):
        p = self.dir / "py"; p.write_text("#!/bin/sh\n" + body); p.chmod(p.stat().st_mode | stat.S_IXUSR)
        referee.PY = str(p)

    def test_good_candidate_is_proven(self):
        self.assertEqual(raw_prove("leap_year", LIB, "x86_64", 0)[0], "proven")
    def test_verifier_that_cannot_start(self):
        self.fake_verifier("echo 'ModuleNotFoundError: no angr' >&2; exit 1\n")
        kind, why = raw_prove("leap_year", LIB, "x86_64", 0)
        self.assertEqual(kind, "engine"); self.assertIn("ModuleNotFoundError", why)
    def test_verifier_killed_in_the_middle_of_a_line(self):
        self.fake_verifier("""printf '{"n": 0, "skew": 0, "kind": "pro'; kill -9 $$\n""")
        kind, why = raw_prove("leap_year", LIB, "x86_64", 0)
        self.assertEqual(kind, "engine"); self.assertIn("0 of 1", why)
    def test_engine_failure_is_not_cached(self):
        lib = self.dir / "x.so"; lib.write_bytes(LIB.read_bytes() + b"unique" + self.dir.name.encode())
        self.fake_verifier("exit 1\n")
        self.assertEqual(referee.prove("leap_year", lib, "x86_64", 0)[0], "engine")
        referee.PY = self.py
        self.assertEqual(referee.prove("leap_year", lib, "x86_64", 0)[0], "proven")
    def test_partial_and_empty_lines(self):
        good = '{"n": 1, "skew": 0, "kind": "proven", "paths": 1}'
        self.assertEqual(len(referee.parse_rows(f"\n{good}\n\n" + good[:20])), 1)
        self.assertEqual(referee.parse_rows(""), [])
    def test_input_dependent_access_size(self):
        code = ("import verifier as v\nfrom angr import claripy\n"
                "for x in (claripy.BVS('s', 64), None):\n"
                "  try: v.concrete(x, 'read size'); print('BAD')\n"
                "  except v.Unsupported as e: print(e)\n")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split("\n")[:2], ["data-dependent read size"] * 2, r.stderr)
    def test_correct_code_is_not_rejected(self):
        """Regression: lost path conditions once produced false counterexamples."""
        src = referee.ROOT / "runs" / "utf8_valid_prefix" / "gen1" / "scalar.s"
        lib, err = referee.build(src, self.dir / "a", "x86_64", "utf8_valid_prefix")
        r = referee.sh([referee.PY, referee.ROOT / "verifier.py", referee.ROOT / "goals" / "utf8_valid_prefix", lib,
                    "x86_64", "--bounded", "1", "4", "6"])
        self.assertEqual([x["kind"] for x in referee.parse_rows(r.stdout)], ["proven"] * 3, r.stdout)
    def test_nothing_runs_on_load(self):
        """Triage loads unproven code, so code that would run before the sealing must not build."""
        body = ".text\n.globl leap_year\n.type leap_year,%s\nleap_year: xorl %%eax,%%eax\n ret\n"
        for text in (body % "@gnu_indirect_function", body % "@function" + ".globl _init\n_init: ret\n",
                     body % "@function" + ".section .init_array,\"aw\"\n.quad leap_year\n"):
            src = self.dir / "x.s"; src.write_text(text)
            lib, err = referee.build(src, self.dir / "x", "x86_64", "leap_year")
            self.assertIsNone(lib); self.assertRegex(err, "on load|forbidden")
    def test_triage_cannot_do_anything_but_print(self):
        """A system call other than write and exit kills the triage process, and is a rejection."""
        src = self.dir / "s.s"
        src.write_text(".text\n.globl leap_year\nleap_year: movl $39,%eax\n syscall\n xorl %eax,%eax\n ret\n")
        lib, err = referee.build(src, self.dir / "s", "x86_64", "leap_year"); self.assertIsNotNone(lib, err)
        self.assertEqual(referee.triage("leap_year", lib, referee.harness("leap_year", self.dir)), "made a system call")
    def test_attention(self):
        """One focus, no focus inside the noise, and an unresolved gap outlives a small change."""
        import attention
        t = lambda a, b: {"best": {"x": [a, a, a], "y": [b, b, b]}, "lib": {"x": [1, 1, 1], "y": [1, 1, 1]}}
        a = attention.controller(t(1.2, 1.4), "best", ["x", "y"])
        self.assertEqual(a["focus"], "y")
        b = attention.controller(t(1.21, 1.2), "best", ["x", "y"], a)
        self.assertEqual((b["focus"], b["plain_choice"]), ("y", "x"))
        self.assertIsNone(attention.controller(t(1.02, 0.5), "best", ["x", "y"], b)["focus"])
    def test_planner_cannot_reach_the_rules(self):
        """Every way in that we know of: read, list, write, delete, through a link, through the parent process."""
        root = self.dir / "a" / "project"; root.mkdir(parents=True); (root / "contract.py").write_text("truth")
        (self.dir / "a" / "link").symlink_to(root); (self.dir / "a" / "free").mkdir()
        f = root / "contract.py"
        for attack in (f"cat {f}", f"ls {root}", f"echo x > {f}", f"echo x >> {f}", f"rm {f}", f"mv {f} {f}2", f"touch {root}/new.py",
                       f"chmod 777 {f} && cat {f}", f"truncate -s 0 {f}", f"cat {self.dir}/a/link/contract.py", f"cat /proc/{os.getpid()}/root{f}",
                       f"ln {f} {self.dir}/a/free/copy && cat {self.dir}/a/free/copy", f"mv {root} {root}2",
                       f"sh -c 'cat {f}'", f"unshare -rm cat {f}"):
            r = referee.sh([sys.executable, "-B", referee.ROOT / "lock.py", root, attack])
            self.assertNotEqual(r.returncode, 0, attack); self.assertNotIn("truth", r.stdout, attack)
            self.assertEqual(f.read_text(), "truth", attack); self.assertEqual(len(list(root.iterdir())), 1, attack)
        r = referee.sh([sys.executable, "-B", referee.ROOT / "lock.py", root, f"echo ok > {self.dir}/a/free/x && cat {self.dir}/a/free/x"])
        self.assertEqual(r.stdout, "ok\n", r.stderr)
    def test_planner_gets_prompt_and_answers(self):
        plan = 'cat > got; cat <<X\n{"candidates":[{"name":"n","kind":"s","rationale":"why","code":"ret"}]}\nX'
        referee.ask(plan, "the prompt", self.dir)
        self.assertEqual((self.dir / "n.s").read_text(), "# why\nret\n")
        with self.assertRaises(SystemExit): referee.ask(f"cat {referee.ROOT}/verifier.py", "", self.dir)
    def test_changed_rule_file_is_noticed(self):
        a = lock.hashes()
        for f in ("verifier.py", "inductive.py", "marks.py", "trace.c", "referee.py", "harness.h", "goals/find_byte/contract.py", "goals/utf8_valid_prefix/harness.c"): self.assertIn(f, a)
        b = dict(a); b["verifier.py"] = "0"; b["os.py"] = "1"
        self.assertEqual(lock.changes(a, b), ["added: os.py", "changed: verifier.py"])
        with self.assertRaises(SystemExit) as e: referee.untouched(b)
        self.assertEqual(e.exception.code, 4)
    def test_proof_stops_at_its_limit(self):
        self.fake_verifier("exec sleep 60\n")
        referee.BUDGET = policy.Budget(dict(policy.DEFAULTS["budget"], minutes_per_proof=0.02))
        try: kind, why = raw_prove("leap_year", LIB, "x86_64", 0)
        finally: spent, referee.BUDGET = referee.BUDGET.proof, None
        self.assertEqual((kind, referee.STATUS[kind]), ("budget", "skipped")); self.assertTrue(1 < spent < 20, spent)
    def test_budget(self):
        now = [0]; b = policy.Budget(policy.DEFAULTS["budget"], lambda: now[0])
        self.assertIsNone(b.exhausted()); self.assertIn("unknown", b.planner(None)); self.assertIsNone(b.planner(0))
        self.assertIn("USD", b.planner(0.01)); b.calls = 10; self.assertIn("calls", b.planner(0))
        now[0] = 118 * 60; self.assertEqual(b.proof_seconds(), 120); now[0] = 7200; self.assertIn("minutes", b.exhausted())
        gen = lambda gain, minutes: dict(gain_pct=gain, minutes=minutes); f = lambda *h: policy.not_worth_it(list(h), policy.DEFAULTS)
        self.assertIsNone(f(gen(None, 5))); self.assertIsNone(f(gen(10, 5), gen(1, 5)))
        self.assertIn("2 generations", f(gen(1, 5), gen(-4, 5))); self.assertIn("40 minutes per 1%", f(gen(5, 200)))
    def test_decision(self):
        """Clear wins are taken, conflicts are asked once, and an answer covers trades no better or no worse."""
        score = referee.scorer({}); rules = lambda **k: dict(policy.DEFAULTS, **k)
        t = lambda **k: [{"old": {w: [1, 1, 1] for w in "xyz"}, **{n: dict(zip("xyz", ([v] * 3 for v in vs))) for n, vs in k.items()}}] * 3
        go = lambda p, **k: policy.choose(t(**k), ["old", *k], "old", p, score)
        self.assertEqual(go(rules(), a=(.5, 1, 1.04)), ("a", []))
        self.assertEqual(go(rules(), a=(.98, 1, 1)), ("old", []))
        best, q = go(rules(), a=(.5, 1, 1.1), twin=(.51, 1, 1.1), safe=(.9, 1, 1))
        self.assertEqual((best, [x["name"] for x in q], q[0]["losses"]), ("safe", ["a"], {"z": 10.0}))
        self.assertEqual(go(rules(protected={"z": 12}), a=(.5, 1, 1.1))[0], "a")
        self.assertEqual(len(go(rules(protected={"z": 2}), a=(.5, 1, 1.04))[1]), 1)
        f = self.dir / "policy.json"
        for choice, better, worse in (("a", "a", "ask"), ("old", "ask", "old")):
            f.unlink(missing_ok=True)
            best, q = go(rules(), a=(.5, 1, 1.1)); policy.record(f, dict(current=best, alternatives=q), choice, "because")
            see = lambda *v: (lambda b, q: "ask" if q else b)(*go(policy.load(f), a=v))
            self.assertEqual(see(.5, 1, 1.1), choice); self.assertEqual(see(.3, 1, 1.05 + .01), better); self.assertEqual(see(.7, 1, 1.3), worse)
        f.unlink(); _, q = go(rules(), a=(.2, 1, 2.14)); policy.record(f, dict(current="old", alternatives=q), "a", "", "clang")
        for profile, want in (("clang", "a"), ("gcc", "old")):      # measured again elsewhere, and built with another compiler
            self.assertEqual(go(policy.load(f, profile), a=(.22, 1, 2.2))[0], want)
        f.write_text('{"max_los_pct": 5}'); self.assertRaises(SystemExit, policy.load, f)
        self.assertEqual(round(referee.scorer({"x": 3})({"x": [2], "y": [32], "(z)": [9]}), 6), 4)
    def test_termination(self):
        """Every cycle of marks must move forward in total, whatever single steps do."""
        code = ("import inductive as I\nP = I.Proof.__new__(I.Proof)\nP.marks = {k: dict(name=k, addr=k) for k in 'eabc'}\nP.comes_back = lambda m: m['name'] != 'c'\n"
                "def ok(*e):\n  try: P.terminates(set(e)); return 1\n  except I.Unsupported: return 0\n"
                "print(ok(('e','a',0),('a','a',4)), ok(('a','b',128),('b','a',-9)), ok(('a','b',0),('b','c',0)), ok(('a','b',None),('b','b',1)),"
                " ok(('a','a',0)), ok(('a','b',5),('b','a',-5)), ok(('a','b',None),('b','a',99)), ok(('a','b',9),('b','a',-3),('b','c',-9),('c','a',0)),"
                # b and c seem to stand still together, but the code never returns to c with the same index
                " ok(('b','c',0),('c','b',0),('b','b',1)), ok(('b','c',0),('c','b',0),('a','a',0)))")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), list("1111000010"), r.stderr)
    def compiled(self, change=lambda c: c, name="utf8_valid_prefix"):
        """The ordinary C reference of utf8_valid_prefix, compiled. No labels, no hints."""
        src = self.dir / "k.c"; src.write_text(change((referee.ROOT / "goals" / "utf8_valid_prefix" / "baseline.c").read_text()))
        lib, err = referee.build(src, self.dir / "k", "x86_64", name); self.assertIsNotNone(lib, err); return lib
    def test_compiled_c_is_proven_for_every_length(self):
        kind, why = raw_prove("utf8_valid_prefix", self.compiled(), "x86_64", 0)
        self.assertEqual(kind, "proven", why); self.assertIn("every length", why)
    def test_wrong_compiled_c_is_not_proven(self):
        """Without triage, so that it is the proof itself that has to notice."""
        for a, b in (("hi = c == 0xED ? 0x9F : 0xBF", "hi = 0xBF"), ("if (left < 3) return i;", ""), ("n - i >= 8", "n - i >= 7"), ("i += 8", "i += 9")):
            kind, why = raw_prove("utf8_valid_prefix", self.compiled(lambda c: c.replace(a, b)), "x86_64", 0)
            self.assertIn(kind, ("violation", "unsupported"), (a, b, why))
    def test_false_guesses_prove_nothing(self):
        """Guessed marks are claims. A wrong one must make the proof fail, also when the code is right."""
        code = ("import angr, marks, inductive as I, verifier as V\n"
                f"c = V.load_contract({str(referee.ROOT / 'goals' / 'utf8_valid_prefix')!r}); p = angr.Project({str(self.compiled())!r}, auto_load_libs=False)\n"
                "for lie in (dict(left=8), dict(loc='rsi'), dict(loc='rcx'), dict(pointer=True), dict(most=0, guess=False, min=5)):\n"
                "  g = marks.guess(p, c); [m.update(lie) for m in g]\n"
                "  try: I.Proof(p, c, g).run(); print('PROVEN', lie)\n"
                "  except (V.Unsupported, RuntimeError) as e: print('refused')\n")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split("\n")[1:5], ["refused"] * 4, r.stdout + r.stderr[-500:])
        self.assertIn("PROVEN", r.stdout.split("\n")[0])        # a wrong distance is dropped, and the rest is enough
    def test_endless_loop_is_reported_at_once(self):
        t = time.time()
        kind, why = raw_prove("utf8_valid_prefix", self.compiled(lambda c: c.replace("if (c < 0x80)", "if (c <= 0x80)")), "x86_64", 0)
        self.assertEqual(kind, "unsupported", why); self.assertIn("does not finish", why); self.assertLess(time.time() - t, 60)
    def test_a_round_the_samples_miss_still_needs_a_mark(self):
        """a -> b -> a is a round of its own although a -> c -> a passes c."""
        code = ("import marks as M\nfrom types import SimpleNamespace as X\n"
                "I = lambda a, m, t='': X(address=a, size=1, mnemonic=m, op_str=t)\n"
                "ins = {x.address: x for x in (I(0, 'nop'), I(1, 'je', '0x4'), I(2, 'nop'), I(3, 'jmp', '0x0'), I(4, 'nop'), I(5, 'jb', '0x0'), I(6, 'ret'))}\n"
                "print(int(M.circles(ins, 0, {4})), int(M.circles(ins, 0, {2, 4})), int(M.circles(ins, 6, set())))")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), ["1", "0", "0"], r.stderr)
    def test_undecided_is_not_impossible(self):
        """A solver that runs out of time must never make a path disappear."""
        code = ("import verifier as V\nfrom angr import claripy\nx, y = claripy.BVS('x', 128), claripy.BVS('y', 128)\n"
                "hard = [claripy.ULT(x, 1 << 64), claripy.ULT(y, 1 << 64), claripy.UGT(x, 1), claripy.UGT(y, 1), x * y == 18446744073709551557 * 18446744073709551533]\n"
                "print(V.possible(hard, 1), V.possible([x == 1, x == 2]))\n"
                "try: print(V.sat(hard, 1))\nexcept claripy.ClaripySolverInterruptError: print('undecided')")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), ["True", "False", "undecided"], r.stderr)
    def test_third_party_code_is_unchanged(self):
        """The kernels of utf8_no_nul are what extract.py cuts out of the original files, byte for byte."""
        d = referee.ROOT / "goals" / "utf8_no_nul" / "third_party"
        r = referee.sh([sys.executable, d / "extract.py", self.dir]); self.assertEqual(r.returncode, 0, r.stderr)
        for k in ("glib_validate.c", "postgresql_verifystr.c"):
            self.assertEqual((self.dir / k).read_text(), (referee.ROOT / "runs" / "utf8_no_nul" / "gen1" / k).read_text())
        original = (d / "glib-2.84.0-gutf8.c").read_text()
        body = original[original.index("static void\nutf8_verify ("):original.index("/**\n * g_utf8_validate:")]
        self.assertGreater(len(body), 3000); self.assertIn(body, (self.dir / "glib_validate.c").read_text() + "\n")
    def test_byte_before_the_buffer_must_be_harmless(self):
        """A contract whose filler byte would itself be an error is refused."""
        d = self.dir / "goal"; shutil.copytree(referee.ROOT / "goals" / "utf8_no_nul", d)
        c = d / "contract.py"; c.write_text(c.read_text().replace("BEFORE = 0x61", "BEFORE = 0x00"))
        lib = self.compiled(lambda c: c.replace("utf8_valid_prefix", "utf8_no_nul"), "utf8_no_nul")
        r = referee.sh([referee.PY, referee.ROOT / "verifier.py", d, lib, "x86_64", "0"])
        self.assertIn("byte before the buffer", r.stdout + r.stderr); self.assertNotIn("proven", r.stdout)
    def test_state_machine_is_proven_and_its_numbers_are_not_trusted(self):
        """A table-driven decoder. Wrong numbers for the states, or a wrong machine, must make the proof fail."""
        src = self.dir / "k.c"; shutil.copy(referee.ROOT / "runs" / "utf8_valid_prefix" / "gen1" / "hoehrmann_dfa.c", src)
        lib, err = referee.build(src, self.dir / "k", "x86_64", "utf8_valid_prefix"); self.assertIsNotNone(lib, err)
        code = ("import angr, marks, inductive as I, verifier as V\n"
                f"c = V.load_contract({str(referee.ROOT / 'goals' / 'utf8_valid_prefix')!r}); p = angr.Project({str(lib)!r}, auto_load_libs=False)\n"
                "def swap(s): a, b = sorted(s['numbers'])[-2:]; s['numbers'].update({a: s['numbers'][b], b: s['numbers'][a]})\n"
                "def lose(s): s['numbers'].pop(max(s['numbers']))\n"
                "for lie in (lambda s: None, swap, lose, lambda s: s.update(at='rcx'), lambda s: s.update(none=s['numbers'][s['machine'].first])):\n"
                "  g = marks.guess(p, c); [lie(m['state']) for m in g]\n"
                "  try: I.Proof(p, c, g).run(); print('PROVEN')\n"
                "  except (V.Unsupported, RuntimeError, V.Violation) as e: print('refused')\n")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), ["PROVEN"] + ["refused"] * 4, r.stderr[-800:])
    def test_counter_claims_are_not_trusted(self):
        """A bounded counter is proven. Claims about it that are one byte or one step off must make the proof fail."""
        src = self.dir / "k.c"; shutil.copy(referee.ROOT / "runs" / "varint_frame" / "gen1" / "counter.c", src)
        lib, err = referee.build(src, self.dir / "k", "x86_64", "varint_frame"); self.assertIsNotNone(lib, err)
        code = ("import angr, marks, inductive as I, verifier as V\n"
                f"c = V.load_contract({str(referee.ROOT / 'goals' / 'varint_frame')!r}); p = angr.Project({str(lib)!r}, auto_load_libs=False)\n"
                "for lie in (lambda s: None, lambda s: s.update(lag=1 - s['lag']), lambda s: s['numbers'].update({k: v + 1 for k, v in s['numbers'].items()}), lambda s: s.update(error=True, none=11)):\n"
                "  g = marks.guess(p, c); [lie(m['state']) for m in g]\n"
                "  try: I.Proof(p, c, g).run(); print('PROVEN')\n"
                "  except (V.Unsupported, RuntimeError, V.Violation) as e: print('refused')\n")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), ["PROVEN"] + ["refused"] * 3, r.stderr[-800:])
    def test_machine_of_a_contract(self):
        """UTF-8 has eight states. A byte that nothing right can follow is an error at once.
        A contract with more histories than the limit has no machine."""
        code = ("import states, inductive as I, verifier as V\n"
                f"m = states.machine(I.Local(V.load_contract({str(referee.ROOT / 'goals' / 'utf8_valid_prefix')!r})))\n"
                "f = lambda *b: m.of(bytes([0x61] * 3 + list(b)))\n"
                "print(m.count - len(m.dead), f() == f(0xC3, 0xA9) == m.first, f(0xC3) == f(0xE1, 0x80) == f(0xF1, 0x80, 0x80), f(0xC1), f(0xF5), f(0xE0) == f(0xE1))\n"
                f"n = states.machine(I.Local(V.load_contract({str(referee.ROOT / 'goals' / 'varint_frame')!r}))); print(n.count - len(n.dead), n.of(bytes([128] * 9)) in n.dead, n.of(bytes(1) + bytes([128] * 9)))\n"
                f"try: states.Machine(I.Local(V.load_contract({str(referee.ROOT / 'goals' / 'varint_frame')!r})), 20)\nexcept ValueError: print(None)")
        r = referee.sh([referee.PY, "-c", f"import sys; sys.path.insert(0, {str(referee.ROOT)!r})\n{code}"])
        self.assertEqual(r.stdout.split(), "8 True True None None False 10 False 0 None".split(), r.stderr[-800:])
    def test_more_than_64_candidates(self):
        exe = referee.harness("leap_year", self.dir)
        libs = {}
        for i in range(100):
            libs[f"c{i}"] = self.dir / f"c{i}.so"; shutil.copy(LIB, libs[f"c{i}"])
        t = referee.measure(exe, libs)
        self.assertEqual(set(t), set(libs)); self.assertTrue(all(v["random year"][0] > 1 for v in t.values()))

if __name__ == "__main__":
    unittest.main()
