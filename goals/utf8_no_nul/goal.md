# Goal: utf8_no_nul

Return the length of the longest prefix of `buf[0..len)` that is well-formed UTF-8
(RFC 3629) and holds no zero byte, as GLib and PostgreSQL define valid text. The result is `len` when the whole buffer is valid. Otherwise it is
the index of the first byte of the first character that is malformed, zero or cut off by the
end of the buffer.

- Signature: `size_t utf8_no_nul(const uint8_t *buf, size_t len)`
- Malformed: overlong forms (C0 AF), surrogates (ED A0 80 to ED BF BF), above U+10FFFF
  (F4 90 80 80 and up), bytes 00, C0, C1, F5 to FF, missing or stray continuation bytes.
- A character cut off by the end counts as an error at its first byte.
- Never read outside the buffer. Any alignment. Any length from 0 to 2^31 - 1.
- Target: x86-64-v3 (AVX2, BMI).
- Performance, equal weight, mixed alignment: ASCII, mixed text (ASCII runs, Hebrew, Greek,
  emoji), mixed text with one late error, Hebrew and Greek only, emoji only, text with long
  ASCII runs, all at 4 KB; ASCII and mixed text at 512 B. Other mixes are kept hidden and are
  used to check that an improvement is general.
