#!/bin/bash
# Fails if an x86_64 program uses AVX outside functions that are only called after checking the
# processor for it. Many Celeron, Pentium and pre-2011 processors have no AVX.
set -euo pipefail
for f in "$@"; do
    found=$(${OBJDUMP:-objdump} -d --no-show-raw-insn "$f" | awk '
        /^[0-9a-f]+ </ { fn = $2 }
        $2 ~ /^v[a-z0-9]+$/ && /%[xyz]mm/ { seen[fn] = 1 }
        END { for (fn in seen) print fn }' | grep -viE 'avx|aesni|vaes' || true)
    if [ -n "$found" ]; then
        echo "$f needs AVX in $(wc -l <<<"$found") functions, for example:"
        head -5 <<<"$found"
        exit 1
    fi
    echo "$f runs without AVX"
done
