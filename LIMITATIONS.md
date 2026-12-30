# Limitations

## What a proof rests on

- **The contract.** The proof says that the code meets `contract.py`. If the contract is wrong, so is the result.
- **angr and Z3**, and that angr's model of the processor instructions is right.
- **One binary.** See `out/GOAL.proof.json`. Nothing follows for the same source built differently.
- Speed is measured, never proven. The published times come from one cloud machine.

## What is proven, and what is not

Built by clang 18 -O3 (the profile the tool uses), everything in the table of the README is proven. Other builds
were tried by hand:

| Function | clang | gcc 13 |
| --- | --- | --- |
| GLib `g_utf8_validate_len` | proven at -O3 | proven at -O2 and -O3 |
| PostgreSQL `pg_utf8_verifystr` | proven at -O2 and -O3 | **unproven** at -O2 (step limit) and -O3 (did not finish within 5 minutes) |
| Hoehrmann's decoder | proven at -O3 | proven at -O2 and -O3 |
| `varint_frame`: byte counter, shift counter | proven at -O3 | proven at -O2 and -O3 |
| `varint_frame`: sticky overflow flag | proven at -O3 | **unproven** |

That is why PostgreSQL's function is selected for the clang profile only, and GLib's is the fallback if gcc is
needed. `unproven` is not a sign of a bug: no bug was found in either project's function.

- `utf8_no_nul`: any content and alignment, lengths 0 to 2^31 - 1.
- `varint_frame`: any content and alignment, lengths up to 2^61. It accepts padded encodings (`80 00` is 0), as
  Protocol Buffers does. **It is not a check for canonical encoding.** The offset of an error is the start of the
  offending value.
- `find_byte`: only lengths 0 to 160 are proven, longer ones are tested. `leap_year`: safety is proven, and all
  2^32 inputs are run.

## C that the verifier can follow

- One index says how far the input was checked, and reads are at a constant distance from it.
- No writes to memory other than local variables. No calls to other libraries, no function pointers.
- A constant table may be read at a place that depends on the data, up to 1,024 reachable places.
- The state of a decoder may be kept in one register if it follows from the last bytes by the contract. This
  includes counters with a limit, such as the number of bytes of a varint. An error value may stay until the end if
  the code then starts over from the beginning.
- A last block that overlaps the previous one goes in a `static noinline` function that gets the new index.
- A loop over the bytes of one value needs a fixed upper limit of rounds.

**Not supported: a value accumulated between rounds**, such as the decoded number of a varint kept across
iterations of a single loop. Decoders that finish each value in an inner loop do not need it. Support is postponed
until after this release.

Correct code in another style is `unproven` and is not selected. The proof is a strict gate: it may also refuse a
harmless change to a table or to the code. That says that the code was not proven. It does not measure the
quality of the table.

## Platforms

- Linux on x86-64 with AVX2. No Windows or macOS without a Linux environment.
- Proofs for every length exist for x86-64 only. For ARM64, only LLVM IR candidates of `find_byte` and `leap_year` are
  built and proven, and they run in QEMU if it is installed. Nothing was timed on real ARM hardware.
- A proof takes from 15 seconds to a few minutes.
- The sandbox for `--planner` needs Linux 6.2 or newer. It does not protect copies of this folder elsewhere. The
  cost of a planner call is what you declare; the tool cannot check it.
