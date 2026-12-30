#!/bin/sh
# Established validators (downloaded by cargo), for comparison only. Usage: build.sh OUT_DIR
set -e
cd "$(dirname "$0")"; out=$(realpath "$1"); t="$out/cargo"
export RUSTFLAGS="-C target-cpu=x86-64-v3"
(cargo build -q --release --target-dir "$t/std"; cp "$t/std/release/librefs.so" "$out/Rust std.so") &
(cargo build -q --release --target-dir "$t/s8" --features simd8; cp "$t/s8/release/librefs.so" "$out/simdutf8 (Rust).so") &
wait
cpp=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/simdutf-0.7.0/cpp | head -1)
clang++ -O3 -fPIC -fvisibility=hidden -c "$cpp/simdutf.cpp" -o "$t/simdutf.o"
for i in haswell icelake; do
  clang++ -O3 -fPIC -shared -fvisibility=hidden -DIMPL="\"$i\"" -I"$cpp" simdutf_ref.cpp "$t/simdutf.o" -o "$out/simdutf $i.so"
done
