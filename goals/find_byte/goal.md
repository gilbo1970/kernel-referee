# Goal: find_byte

Given a buffer of `n` bytes and a byte value `c`, return the index of the first
byte equal to `c`. If there is none, return `n`.

- Signature: `size_t find_byte(const uint8_t *buf, size_t n, uint8_t c)`
- Never read outside `buf[0..n)`, not even inside the same page. No writes.
- The upper bits of the register that carries `c` may hold garbage.
- Target: x86-64-v3 (AVX2, BMI). ARM64 when the candidate is portable IR.
- Performance: equal weight to very short inputs (0-32), 256 B, 4 KB and 64 KB.
