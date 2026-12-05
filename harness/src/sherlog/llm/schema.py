"""JSON Schema for structured output from a Pydantic model: self-contained and strict."""

from __future__ import annotations

from pydantic import BaseModel


def strict_schema(model: type[BaseModel]) -> dict:
    """Inline ``$defs``, drop titles/defaults, and require every property (no extras)."""
    schema = model.model_json_schema()
    defs = schema.pop("$defs", {})

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(dict(defs[node["$ref"].rsplit("/", 1)[-1]]))
            out = {k: walk(v) for k, v in node.items() if k not in ("title", "default")}
            if out.get("type") == "object" and "properties" in out:
                out["required"] = list(out["properties"])
                out["additionalProperties"] = False
            return out
        if isinstance(node, list):
            return [walk(x) for x in node]
        return node

    return walk(schema)
