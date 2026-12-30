#include "simdutf.h"
#include <cstdlib>
static const simdutf::implementation *impl = [] {
  auto p = simdutf::get_available_implementations()[IMPL];
  if (!p || !p->supported_by_runtime_system()) abort();
  return p; }();
extern "C" __attribute__((visibility("default"))) size_t utf8_valid_prefix(const uint8_t *b, size_t n) {
  auto r = impl->validate_utf8_with_errors((const char *)b, n);
  return r.error ? r.count : n;
}
