#!/bin/sh
# Checks the two demo goals from scratch: builds the C files, proves them for every length, tests,
# measures and selects. Takes about 10 minutes on 4 cores. Run setup from README.md first.
cd "$(dirname "$0")" || exit 1
py=${REFEREE_PYTHON:-python3}
for tool in clang ld.lld llvm-nm; do command -v $tool >/dev/null || { echo "missing: $tool (see README.md)"; exit 1; }; done
$py -c "import angr" 2>/dev/null || { echo "angr is not installed for $py (see README.md)"; exit 1; }
grep -qw avx2 /proc/cpuinfo || { echo "this CPU has no AVX2"; exit 1; }
for goal in varint_frame utf8_no_nul; do
  echo "== $goal"
  $py referee.py run $goal --prove-all; code=$?
  # 3 is a real answer: every proof is done, but on this machine the choice needs a person.
  [ $code = 0 ] || [ $code = 3 ] || exit $code
done
echo "== what each proof covers"
cat out/varint_frame.proof.json out/utf8_no_nul.proof.json
