use std::slice::from_raw_parts;
#[no_mangle]
pub unsafe extern "C" fn utf8_valid_prefix(b: *const u8, n: usize) -> usize {
    let s = from_raw_parts(b, n);
    #[cfg(feature = "simd8")]
    { simdutf8::compat::from_utf8(s).map_or_else(|e| e.valid_up_to(), |_| n) }
    #[cfg(not(feature = "simd8"))]
    { std::str::from_utf8(s).map_or_else(|e| e.valid_up_to(), |_| n) }
}
