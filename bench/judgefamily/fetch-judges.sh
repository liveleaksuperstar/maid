#!/bin/sh
# Download the two cross-family judge models (needs network: run by hand or from the PC session,
# not as a queue job). Both Apache-2.0, not gated. About 8.8 GB in all. Resumable (curl -C -).
#   Gemma 4 E4B instruct, Q4_0 (Google, ggml-org's official GGUF): 4.59 GB
#   Granite 4.0 H-Tiny instruct, Q4_K_M (IBM, official GGUF):       4.23 GB
# Needs llama.cpp new enough for both architectures (gemma4: April 2026; granite hybrid: 2025);
# nerv's build from 2026-12-10 master qualifies.
set -eu
d=${JUDGE_MODELS:-$HOME/models/judges}
mkdir -p "$d"
get() { [ -s "$d/$2" ] && [ ! -f "$d/$2.part" ] && { echo "have $2"; return 0; }
        curl -fL -C - -o "$d/$2.part" "https://huggingface.co/$1/resolve/main/$2" && mv "$d/$2.part" "$d/$2"; }
get ggml-org/gemma-4-E4B-it-GGUF gemma-4-E4B-it-Q4_0.gguf
get ibm-granite/granite-4.0-h-tiny-GGUF granite-4.0-h-tiny-Q4_K_M.gguf
ls -la "$d"
