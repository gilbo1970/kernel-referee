# kernel-referee

Proves, measures and chooses between implementations of a small C function.

You write down once what the right answer is (a *contract*). You then put any number of implementations
next to it, written by people or by AI. The tool compiles each one and works on the **final machine code**:

1. it proves that the code meets the contract for every input, or refuses it,
2. it tests and times the code against `clang -O3` of a plain reference and, where given, established libraries,
3. it selects the fastest one that is proven, and asks you when the choice is a real trade-off.

Correct code that the verifier cannot follow is refused too (`unproven`). Read
[LIMITATIONS.md](LIMITATIONS.md) before you rely on a result.

## What is proven here

| Function | Result, as built by clang 18 -O3 |
| --- | --- |
| `g_utf8_validate_len` from GLib 2.84.0, function bodies unchanged | proven for every length up to 2^31 - 1 |
| `pg_utf8_verifystr` from PostgreSQL 17.2, function bodies unchanged | proven for every length up to 2^31 - 1 |
| Three forms of a bounded varint counter (`varint_frame`) | proven for every length up to 2^61 |
| Hoehrmann's table-driven UTF-8 decoder, with a loop written here | proven for every length |

"Every length" is a proof by induction over the loops, not a set of tested lengths. Each proof covers the
result, every read (inside the buffer) and every write (own stack only).

## Setup

You need Linux on x86-64 with AVX2 (on Windows, use WSL), clang and lld 18, and Python 3.12 or newer.
It was tested with Python 3.13 and Ubuntu clang 18.1.3.

```
sudo apt install clang-18 lld-18 llvm-18        # clang, ld.lld and llvm-nm must be on the PATH under these names
export PATH=/usr/lib/llvm-18/bin:$PATH
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

If angr lives in another environment, set `REFEREE_PYTHON=/path/to/venv/bin/python`.

## Try it

```
./demo.sh                                # both demo goals, about 10 minutes on 4 cores
```

or one goal at a time:

```
python3 referee.py run varint_frame --prove-all      # is a stream of varints well formed?
python3 referee.py run utf8_no_nul --prove-all       # GLib against PostgreSQL
```

For each implementation you should see `verified  every length, ...`. The times are ticks per byte on your
machine and will differ from the ones in `runs/*/results.json`, which come from one cloud machine.

For `utf8_no_nul` the choice is a real trade-off. PostgreSQL's function is faster in total, but slower when an
error comes late in the text, because it then starts over. The recorded answer in
`goals/utf8_no_nul/policy.json` accepts that. If your machine shows a clearly different trade, the run ends with
exit code 3 and asks you:

```
python3 referee.py decide utf8_no_nul postgresql_verifystr --why "our input is almost always valid"
```

## What a proof covers: `proof.json`

Every selection writes `out/GOAL.proof.json` next to the selected library:

```json
{
 "goal": "utf8_no_nul",
 "selected": "postgresql_verifystr",
 "source": "runs/utf8_no_nul/gen1/postgresql_verifystr.c",
 "source_sha256": "a1be741343c2d9161762b3e86f09a1ef090911cd0be88dd8e1b513a9fe976993",
 "binary_sha256": "fee799083e2dee4ba027271ecc9a4f7d13d7d2f92a277500ce428722fa68a8d7",
 "contract_sha256": "9dcce454d641746fcb439ba07ddd05425f790d1ee82f85779aa1002d899b3992",
 "proof": "every length, 50 paths, 195 steps, 111.63s",
 "profile": "clang -O3 x86-64-v3",
 "compiler": "Ubuntu clang version 18.1.3 (1ubuntu1)",
 "scope": "The proof holds for exactly this binary. The same source built by another compiler, version or flag is another binary. It has no proof until the verifier has proven that one, and it may be unproven there although it is right."
}
```

A proof belongs to **one binary**. The same source built by another compiler, version or flag is another
binary, with no proof until the verifier has proven that one. A recorded decision is tied to the build
profile in the same way.

## Check your own code

For an existing goal, put `my_version.c` in `runs/GOAL/gen1/` and run the goal again. Plain C is enough,
without annotations. The style that the verifier can follow is described in
[LIMITATIONS.md](LIMITATIONS.md#c-that-the-verifier-can-follow).

For a new goal, create `goals/NAME/` with three files. `varint_frame` is the smallest example with a proof for
every length:

| File | Content |
| --- | --- |
| `contract.py` | what the right answer is. **Everything rests on this file, so read it carefully** |
| `harness.c` | tests and timing |
| `goal.md` | the goal in words |

A changed rule file (contract, verifier, tests, controls) stops every run until you accept it:

```
python3 referee.py approve
```

This first runs the tool tests, the wrong-on-purpose versions and random mutations, so that a weakened
verifier is noticed. It took about 57 minutes on 4 cores.

## How it works

1. **Triage**, under a second. Short edge cases run natively in a sealed process. It can reject, never accept.
2. **Guess.** `marks.py` finds the loops in the binary, runs the function on samples and guesses what holds at
   each loop head: which register is the index, which one holds the state of a decoder.
3. **Prove.** `inductive.py` proves every guess at every arrival, using angr and Z3, and only then relies on it.
   A wrong guess can only make a proof fail.
4. **Decoders with a state.** `states.py` derives the state machine from the contract. Lookup tables are read
   from the binary itself, so a corrupted table fails the proof.
5. **Select.** A candidate must improve the total by 3% and may not slow any workload by more than 5%.
   Otherwise the decision is yours. Budgets for time, proofs, planner calls and money are in `policy.py`.

| Status | Meaning |
| --- | --- |
| `verified` | proven, and passed the tests |
| `rejected` | shown to be wrong: a counterexample, a failed test or forbidden code |
| `unproven` | the verifier cannot decide. Says nothing about whether the code is right |
| `skipped` | passed triage but too slow to win, so it was not proven. `--prove-all` proves it too |
| `error` | the tools failed. Says nothing about the candidate |

## How the verifier itself is checked

```
python3 test_tools.py            # 29 tests: failures must be loud and never count as a proof
python3 referee.py selftest      # 33 wrong-on-purpose versions must all be rejected
python3 mutate.py varint_frame runs/varint_frame/gen1/counter.c 14 --proof-only
```

`mutate.py` makes small random mistakes in a proven version. A mutant that the proof accepts and the tests
reject is a hole in the verifier, and `HOLES: 0` means that none was found.

## Files

| Path | Content |
| --- | --- |
| `referee.py` | the driver: build, prove, test, measure, select |
| `verifier.py`, `inductive.py`, `states.py`, `marks.py`, `trace.c` | the verifier |
| `policy.py`, `attention.py` | budget, trade-offs, and which workload is weakest |
| `lock.py`, `truth.lock` | fingerprints of the rule files, and the sandbox for a planner |
| `mutate.py`, `test_tools.py`, `controls/` | checks of the verifier itself |
| `goals/` | demo goals `utf8_no_nul` and `varint_frame`. The tests also use `utf8_valid_prefix`, `find_byte` and `leap_year` |
| `runs/GOAL/gen1/` | the implementations |

An AI can also propose implementations: `--planner CMD --planner-cost USD` runs any command that reads a prompt
and prints JSON (see the top of `referee.py`). It runs under Landlock (Linux 6.2 or newer) and cannot reach this
folder. No model has produced a proven winner through this option yet.

## License

The tool is under the [MIT license](LICENSE). Code from GLib (LGPL-2.1-or-later), PostgreSQL and Bjoern Hoehrmann
keeps its own license, see [THIRD_PARTY.md](THIRD_PARTY.md).

The code was written with Claude, an AI model by Anthropic, under the direction of the repository owner.
