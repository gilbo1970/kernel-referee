// WRONG ON PURPOSE: reads the fourth byte of a character that the end cuts off
// MODIFIED copy, 2026-12: one mistake was added to test the verifier. Not the code of the original project.
// GLib 2.84.0, glib/gutf8.c: g_utf8_validate_len.
// Copyright (C) 1999 Tom Tromey
// Copyright (C) 2000, 2015-2022 Red Hat, Inc.
// Copyright (C) 2022-2023 David Rheinsberg
// SPDX-License-Identifier: LGPL-2.1-or-later (see LICENSES/)
// Cut from the original file on 2026-12-29. The type names and the wrapper around them were added.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t guint8; typedef uint64_t guint64; typedef size_t gsize; typedef char gchar; typedef int gboolean;
typedef const void *gconstpointer; typedef void *gpointer; typedef uintptr_t guintptr;
#define GLIB_SIZEOF_VOID_P 8
#define G_GNUC_CHECK_VERSION(a, b) 1
#define G_UNLIKELY(x) (__builtin_expect(!!(x), 0))
// ---- from glib-2.84.0-gutf8.c
#define align_to(_val, _to) (((_val) + (_to) - 1) & ~((_to) - 1))

static inline guint8
load_u8 (gconstpointer memory,
         gsize         offset)
{
  return ((const guint8 *)memory)[offset];
}

#if G_GNUC_CHECK_VERSION(4,8) || defined(__clang__)
# define _attribute_aligned(n) __attribute__((aligned(n)))
#elif defined(_MSC_VER)
# define _attribute_aligned(n) __declspec(align(n))
#else
# define _attribute_aligned(n)
#endif

static inline gsize
load_word (gconstpointer memory,
           gsize         offset)
{
#if GLIB_SIZEOF_VOID_P == 8
  _attribute_aligned(8) const guint8 *m = ((const guint8 *)memory) + offset;

  return ((guint64)m[0] <<  0) | ((guint64)m[1] <<  8) |
         ((guint64)m[2] << 16) | ((guint64)m[3] << 24) |
         ((guint64)m[4] << 32) | ((guint64)m[5] << 40) |
         ((guint64)m[6] << 48) | ((guint64)m[7] << 56);
#else
  _attribute_aligned(4) const guint8 *m = ((const guint8 *)memory) + offset;

  return ((guint)m[0] <<  0) | ((guint)m[1] <<  8) |
         ((guint)m[2] << 16) | ((guint)m[3] << 24);
#endif
}

/* The following constants are truncated on 32-bit machines */
#define UTF8_ASCII_MASK ((gsize)0x8080808080808080L)
#define UTF8_ASCII_SUB  ((gsize)0x0101010101010101L)

static inline int
utf8_word_is_ascii (gsize word)
{
  /* True unless any byte is NULL or has the MSB set. */
  return ((((word - UTF8_ASCII_SUB) | word) & UTF8_ASCII_MASK) == 0);
}

static void
utf8_verify_ascii (const char **strp,
                   gsize       *lenp)
{
  const char *str = *strp;
  gsize len = lenp ? *lenp : strlen (str);

  while (len > 0 && load_u8 (str, 0) < 128)
    {
      if ((gpointer) align_to ((guintptr) str, sizeof (gsize)) == str)
        {
          while (len >= 2 * sizeof (gsize))
            {
              if (!utf8_word_is_ascii (load_word (str, 0)) ||
                  !utf8_word_is_ascii (load_word (str, sizeof (gsize))))
                break;

              str += 2 * sizeof(gsize);
              len -= 2 * sizeof(gsize);
            }

          while (len > 0 && load_u8 (str, 0) < 128)
            {
              if G_UNLIKELY (load_u8 (str, 0) == 0x00)
                goto out;

              ++str;
              --len;
            }
        }
      else
        {
          if G_UNLIKELY (load_u8 (str, 0) == 0x00)
            goto out;

          ++str;
          --len;
        }
    }

out:
  *strp = str;

  if (lenp)
    *lenp = len;
}

#define UTF8_CHAR_IS_TAIL(_x) (((_x) & 0xC0) == 0x80)

static void
utf8_verify (const char **strp,
             gsize       *lenp)
{
  const char *str = *strp;
  gsize len = lenp ? *lenp : strlen (str);

  /* See Unicode 10.0.0, Chapter 3, Section D92 */

  while (len > 0)
    {
      guint8 b = load_u8 (str, 0);

      if (b == 0x00)
        goto out;

      else if (b <= 0x7F)
        {
          /*
           * Special-case and optimize the ASCII case.
           */
          utf8_verify_ascii ((const char **)&str, &len);
        }

      else if (b >= 0xC2 && b <= 0xDF)
        {
          if G_UNLIKELY (len < 2)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 1)))
            goto out;

          str += 2;
          len -= 2;

        }

      else if (b == 0xE0)
        {
          if G_UNLIKELY (len < 3)
            goto out;
          if G_UNLIKELY (load_u8 (str, 1) < 0xA0 || load_u8 (str, 1) > 0xBF)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;

          str += 3;
          len -= 3;
        }

      else if (b >= 0xE1 && b <= 0xEC)
        {
          if G_UNLIKELY (len < 3)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 1)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;

          str += 3;
          len -= 3;
        }

      else if (b == 0xED)
        {
          if G_UNLIKELY (len < 3)
            goto out;
          if G_UNLIKELY (load_u8 (str, 1) < 0x80 || load_u8 (str, 1) > 0x9F)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;

          str += 3;
          len -= 3;
        }

      else if (b >= 0xEE && b <= 0xEF)
        {
          if G_UNLIKELY (len < 3)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 1)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;

          str += 3;
          len -= 3;
        }

      else if (b == 0xF0)
        {
          if G_UNLIKELY (len < 4)
            goto out;
          if G_UNLIKELY (load_u8 (str, 1) < 0x90 || load_u8 (str, 1) > 0xBF)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 3)))
            goto out;

          str += 4;
          len -= 4;
        }

      else if (b >= 0xF1 && b <= 0xF3)
        {
          if G_UNLIKELY (len < 4)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 1)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 3)))
            goto out;

          str += 4;
          len -= 4;
        }

      else if (b == 0xF4)
        {
          if G_UNLIKELY (len < 3)
            goto out;
          if G_UNLIKELY (load_u8 (str, 1) < 0x80 || load_u8 (str, 1) > 0x8F)
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 2)))
            goto out;
          if G_UNLIKELY (!UTF8_CHAR_IS_TAIL (load_u8 (str, 3)))
            goto out;

          str += 4;
          len -= 4;
        }

      else goto out;
    }

out:
  *strp = str;

  if (lenp)
    *lenp = len;
}

gboolean
g_utf8_validate_len (const char   *str,
                     gsize         max_len,
                     const gchar **end)

{
  utf8_verify (&str, &max_len);

  if (end != NULL)
    *end = str;

  return max_len == 0;
}
// ---- end
size_t utf8_no_nul(const uint8_t *b, size_t n) {
  const char *end; gboolean ok = g_utf8_validate_len((const char *)b, n, &end);
  size_t i = end - (const char *)b;
  return ok == (i == n) ? i : ~(size_t)0;             // the answer and the position must agree
}
