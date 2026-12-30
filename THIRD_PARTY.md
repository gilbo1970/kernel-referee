# Third-party code

The MIT license in `LICENSE` covers the tool. It does not cover these files, which keep their own license.

| Files | Origin | License |
| --- | --- | --- |
| `goals/utf8_no_nul/third_party/glib-2.84.0-gutf8.c` | GLib 2.84.0, `glib/gutf8.c`, unchanged | LGPL-2.1-or-later |
| `runs/utf8_no_nul/gen1/glib_validate.c` | cut from that file by `extract.py`, function bodies unchanged | LGPL-2.1-or-later |
| `controls/utf8_no_nul/glib_*.c` | the same, **with a mistake added on purpose** | LGPL-2.1-or-later |
| `goals/utf8_no_nul/third_party/postgresql-17.2-*` | PostgreSQL 17.2, `wchar.c`, `ascii.h`, `simd.h`, unchanged | PostgreSQL License |
| `runs/utf8_no_nul/gen1/postgresql_verifystr.c` | cut from those files by `extract.py`, function bodies unchanged | PostgreSQL License |
| `controls/utf8_no_nul/pg_*.c` | the same, **with a mistake added on purpose** | PostgreSQL License |
| `runs/utf8_valid_prefix/gen1/hoehrmann_dfa.c`, `controls/utf8_valid_prefix/dfa_*.c` | Bjoern Hoehrmann's UTF-8 decoder table and step, loop written here (the controls contain a mistake on purpose) | MIT |

The license texts are in `LICENSES/`. This project is not affiliated with GLib, PostgreSQL or their authors.

A library built from `glib_validate.c` contains LGPL code. The tool writes such libraries to `out/` and `runs/`, and they
are not part of this repository.

`goals/utf8_valid_prefix/refs/` downloads simdutf and simdutf8 with cargo, for comparison only. The AVX2
versions of `utf8_valid_prefix` are our own code for the published lookup method of John Keiser and Daniel Lemire.
Python packages used at run time: angr (BSD-2-Clause) and Z3 (MIT).
