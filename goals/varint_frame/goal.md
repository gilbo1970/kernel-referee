# Goal: varint_frame

Check that a stream of varints (unsigned LEB128, as in Protocol Buffers) is well formed, without
decoding them. A value needs no more state than how many of its bytes were seen.

- Signature: `uint64_t varint_frame(const uint8_t *buf, size_t len)`
- A value is 1 to 10 bytes. Every byte but the last has bit 7 set. A 10th byte is 0 or 1, or the value
  does not fit 64 bits.
- Result: `status << 62 | offset`. `offset` is where the first byte of the offending value is.
  - status 0: every value is well formed. `offset` is `len`.
  - status 2: overflow. 9 bytes with bit 7 set and a 10th byte above 1.
  - status 3: truncated. The buffer ends inside this value, which is not an overflow so far.
- Padded encodings are accepted (`80 00` is 0), as in Protocol Buffers. This is not a check for canonical encoding.
- `len` is at most 2^61. Never read outside the buffer.
- Target: x86-64-v3 (AVX2, BMI).
