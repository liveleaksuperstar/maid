"""maidmlx: maid's model server for Apple Silicon, on MLX, with JSON-schema constrained output.

maid asks every model for JSON that follows a schema, so that a claim without an evidence ID from
the live store cannot be written. llama-server enforces that with a grammar. mlx_lm's own server
does not: it ignores `response_format` (ml-explore/mlx-lm issue 1007). So maid brings its own small
server: mlx_lm for the model, and llguidance (Rust) to mask every token the schema does not allow.

It runs as its own process, started by `maid serve --engine mlx`, and speaks the same
OpenAI-compatible protocol as llama-server, so maid's client (maid.llm.OpenAICompatModel) talks
to both alike. Like llama-server it never sees the binary under analysis, only prompts.

Install on a Mac with Apple Silicon: pip install "maid[mlx]". Nothing here is imported by maid.
"""
