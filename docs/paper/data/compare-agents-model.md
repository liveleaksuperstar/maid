# Model used in the one-agent against team comparison

Both arms of the compare-agents run used the same model pin, read from `model_pin` in the two
run databases (`maid-eval/agents/run/single/maid.db` and `multi/maid.db` on the machine that
ran it; the databases are not in this repository):

- model: `openai-compat:qwen3.5-4b` (Qwen3.5-4B, Q4_K_M GGUF, sha256 beginning `00fe7986`)
- server: llama.cpp `b12359-b1b770d90d`, context 16,384 tokens, 1 slot
- sampling: temperature 0.2, seed 1, thinking off, JSON-schema output
