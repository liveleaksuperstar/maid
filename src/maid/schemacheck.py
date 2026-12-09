"""Check a model's reply against the JSON schema maid asked for, in pure Python.

maid asks every server for JSON-schema constrained output, and llama-server enforces it with a
grammar. Not every OpenAI-compatible server does: mlx_lm.server ignores `response_format`
(ml-explore/mlx-lm issue 1007), and Ollama's MLX engine accepts it and drops it (ollama issue
17933). Their replies are free text that may happen to parse as JSON with the wrong shape, and
code downstream reads fields it assumes are there. So every reply is checked here before it is
used, whatever the server; one that breaks the schema is a bad reply (ModelError), like one that
does not parse.

Only the keywords maid's schemas use are understood: type, properties, required,
additionalProperties, items, minItems, maxItems, enum, const, anyOf, minLength, maxLength,
pattern, minimum, maximum. `format` is ignored, as JSON Schema allows. Any other keyword makes
`check` raise ValueError, so a schema maid starts to use is never checked by half.
"""

from __future__ import annotations

import re
from typing import Any

KNOWN = {"type", "properties", "required", "additionalProperties", "items", "minItems", "maxItems", "enum",
         "const", "anyOf", "minLength", "maxLength", "pattern", "minimum", "maximum", "format", "description",
         "title"}
MAX_DEPTH = 64  # replies are a few levels deep; a deeper one is refused rather than recursed into

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "null": lambda v: v is None,
}


def check(value: Any, schema: dict, path: str = "$", depth: int = 0) -> str | None:
    """None when `value` satisfies `schema`, else where and how it does not (the first problem)."""
    if depth > MAX_DEPTH:
        return f"{path}: nested deeper than {MAX_DEPTH} levels"
    if not isinstance(schema, dict):
        raise ValueError(f"schema at {path} is not an object")
    unknown = set(schema) - KNOWN
    if unknown:
        raise ValueError(f"schema at {path} uses {sorted(unknown)}, which schemacheck does not check")
    if "anyOf" in schema:
        problems = [check(value, s, path, depth + 1) for s in schema["anyOf"]]
        if all(problems):
            return f"{path}: matches none of {len(problems)} alternatives ({problems[0]})"
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_TYPES[x](value) for x in types):
            return f"{path}: expected {'/'.join(types)}, got {type(value).__name__}"
    if "const" in schema and value != schema["const"]:
        return f"{path}: expected {schema['const']!r}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path}: {str(value)[:40]!r} is not one of the allowed values"
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            return f"{path}: shorter than {schema['minLength']} characters"
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            return f"{path}: longer than {schema['maxLength']} characters"
        if "pattern" in schema and not re.search(schema["pattern"], value):
            return f"{path}: does not match {schema['pattern']}"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            return f"{path}: below {schema['minimum']}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{path}: above {schema['maximum']}"
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            return f"{path}: fewer than {schema['minItems']} items"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return f"{path}: more than {schema['maxItems']} items"
        if isinstance(schema.get("items"), dict):
            for k, v in enumerate(value):
                p = check(v, schema["items"], f"{path}[{k}]", depth + 1)
                if p:
                    return p
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for k in schema.get("required") or ():
            if k not in value:
                return f"{path}: missing {k!r}"
        extra = schema.get("additionalProperties", True)
        for k, v in value.items():
            if k in props:
                p = check(v, props[k], f"{path}.{k}", depth + 1)
                if p:
                    return p
            elif extra is False:
                return f"{path}: unexpected field {str(k)[:40]!r}"
            elif isinstance(extra, dict):
                p = check(v, extra, f"{path}.{k}", depth + 1)
                if p:
                    return p
    return None
