"""Builds single-file kernels from unchanged project sources.  extract.py OUTDIR
Function bodies are copied byte for byte. Only what surrounds them is ours: the type names the
projects define elsewhere, and a wrapper that turns their interface into that of the goal."""
import re, sys
from pathlib import Path
HERE, OUT = Path(__file__).parent, Path(sys.argv[1])
def cut(name, first, last):
    """From the line that starts with `first` through the end of the function whose name starts the line `last`."""
    t = (HERE / name).read_text(); a = t.index("\n" + first) + 1; b = t.index("\n}\n", t.index("\n" + last, a - 1)) + 3
    return f"// ---- unchanged, from {name}\n{t[a:b]}// ---- end\n"
def header(name):
    return f"// ---- {name}, without its own #include \"...\" lines\n" + re.sub(r'^#include "[^"]*"\n', "", (HERE / name).read_text(), flags=re.M) + "// ---- end\n"
(OUT / "glib_validate.c").write_text('''// GLib 2.84.0, glib/gutf8.c: g_utf8_validate_len.
// Copyright (C) 1999 Tom Tromey
// Copyright (C) 2000, 2015-2022 Red Hat, Inc.
// Copyright (C) 2022-2023 David Rheinsberg
// SPDX-License-Identifier: LGPL-2.1-or-later (see LICENSES/)
// Cut from the original file on 2026-12-29. The function bodies are unchanged. The type names and the wrapper around them were added.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t guint8; typedef uint64_t guint64; typedef size_t gsize; typedef char gchar; typedef int gboolean;
typedef const void *gconstpointer; typedef void *gpointer; typedef uintptr_t guintptr;
#define GLIB_SIZEOF_VOID_P 8
#define G_GNUC_CHECK_VERSION(a, b) 1
#define G_UNLIKELY(x) (__builtin_expect(!!(x), 0))
''' + cut("glib-2.84.0-gutf8.c", "#define align_to", "utf8_verify (").replace("// ---- end\n", "") + "\n" +
 (lambda t: t[t.index("gboolean\ng_utf8_validate_len"):t.index("\n}\n", t.index("gboolean\ng_utf8_validate_len")) + 3])((HERE / "glib-2.84.0-gutf8.c").read_text()) + '''// ---- end
size_t utf8_no_nul(const uint8_t *b, size_t n) {
  const char *end; gboolean ok = g_utf8_validate_len((const char *)b, n, &end);
  size_t i = end - (const char *)b;
  return ok == (i == n) ? i : ~(size_t)0;             // the answer and the position must agree
}
''')
(OUT / "postgresql_verifystr.c").write_text('''// PostgreSQL 17.2, src/common/wchar.c: pg_utf8_verifystr.
// Portions Copyright (c) 1996-2024, PostgreSQL Global Development Group
// Portions Copyright (c) 1994, The Regents of the University of California
// SPDX-License-Identifier: PostgreSQL (see LICENSES/)
// Cut from the original files on 2026-12-29. The function bodies are unchanged. The type names and the wrapper around them were added.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t uint8; typedef uint32_t uint32; typedef uint64_t uint64;
#define Assert(x) ((void)0)
#define IS_HIGHBIT_SET(ch) ((unsigned char)(ch) & 0x80)
#define pg_fallthrough
bool pg_utf8_islegal(const unsigned char *source, int length);
''' + header("postgresql-17.2-simd.h") + header("postgresql-17.2-ascii.h") + cut("postgresql-17.2-wchar.c", "pg_utf_mblen(", "pg_utf_mblen(").replace("project\n", "").replace("\npg_utf_mblen", "\nint\npg_utf_mblen")
 + cut("postgresql-17.2-wchar.c", "static int\npg_utf8_verifychar", "pg_utf8_verifystr(") + cut("postgresql-17.2-wchar.c", "bool\npg_utf8_islegal", "pg_utf8_islegal(") + '''
size_t utf8_no_nul(const uint8_t *b, size_t n) { return pg_utf8_verifystr(b, n); }   // its length is an int, see MAX_LEN in contract.py
''')
