from __future__ import annotations

from typing import Any, Iterator

from blue_agent.ai.ai_reasoner import _FINDING_SCHEMA


def _walk_schema(node: Any, path: str = "$") -> Iterator[tuple[str, dict[str, Any]]]:
    if not isinstance(node, dict):
        return
    yield path, node

    props = node.get("properties")
    if isinstance(props, dict):
        for key, child in props.items():
            yield from _walk_schema(child, f"{path}.properties.{key}")

    items = node.get("items")
    if isinstance(items, dict):
        yield from _walk_schema(items, f"{path}.items")
    elif isinstance(items, list):
        for idx, child in enumerate(items):
            yield from _walk_schema(child, f"{path}.items[{idx}]")

    for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
        variants = node.get(key)
        if isinstance(variants, list):
            for idx, child in enumerate(variants):
                yield from _walk_schema(child, f"{path}.{key}[{idx}]")

    defs = node.get("$defs")
    if isinstance(defs, dict):
        for key, child in defs.items():
            yield from _walk_schema(child, f"{path}.$defs.{key}")

    for key in ("definitions", "not", "if", "then", "else", "contains", "propertyNames"):
        child = node.get(key)
        if isinstance(child, dict):
            yield from _walk_schema(child, f"{path}.{key}")

    additional = node.get("additionalProperties")
    if isinstance(additional, dict):
        yield from _walk_schema(additional, f"{path}.additionalProperties")


def test_finding_schema_object_nodes_are_closed() -> None:
    violations: list[str] = []
    required_violations: list[str] = []
    for path, schema in _walk_schema(_FINDING_SCHEMA):
        if schema.get("type") != "object":
            continue
        if schema.get("additionalProperties") is not False:
            violations.append(path)
        properties = schema.get("properties")
        if isinstance(properties, dict):
            required = schema.get("required")
            if not isinstance(required, list):
                required_violations.append(f"{path}:required_missing")
            else:
                required_set = set(required)
                missing = sorted(set(properties.keys()) - required_set)
                if missing:
                    required_violations.append(f"{path}:missing_required={missing}")

    assert not violations, f"object schemas must set additionalProperties=false: {violations}"
    assert not required_violations, (
        "object schemas with properties must list all property keys in required: "
        f"{required_violations}"
    )


def test_finding_schema_recommended_block_shape() -> None:
    properties = _FINDING_SCHEMA.get("properties", {})
    assert isinstance(properties, dict)

    block = properties.get("ai_recommended_block")
    assert isinstance(block, dict)
    assert block.get("type") == "object"
    assert block.get("additionalProperties") is False

    block_props = block.get("properties", {})
    assert isinstance(block_props, dict)
    assert {"scope", "ttl_seconds", "reason", "value"}.issubset(set(block_props.keys()))
    assert block_props["value"].get("type") == ["string", "null"]

    required = block.get("required", [])
    assert isinstance(required, list)
    assert {"scope", "ttl_seconds", "reason", "value"}.issubset(set(required))
