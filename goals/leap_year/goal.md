# Goal: leap_year

Return 1 if `y` is a leap year in the Gregorian calendar, otherwise 0.

- Signature: `uint32_t leap_year(uint32_t y)`
- Must be right for every 32-bit unsigned `y`, 0 to 4294967295.
- No memory access. The upper 32 bits of the argument register may hold garbage.
- Target: x86-64-v3. ARM64 when the candidate is portable IR.
- Performance: latency on unpredictable years.
