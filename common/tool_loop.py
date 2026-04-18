from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from jsonschema import Draft202012Validator, ValidationError


SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "agent_tools.schema.json"


@dataclass
class ToolLoopResult:
    termination_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"termination_reason": self.termination_reason}


def extract_json_from_response(raw: str) -> dict[str, Any]:
    if raw is None:
        raise ValueError("empty_response")
    text = str(raw).strip()
    if not text:
        raise ValueError("empty_response")

    if "```" in text:
        start = text.find("```")
        end = text.rfind("```")
        if end > start:
            inner = text[start + 3 : end]
            inner_lines = inner.splitlines()
            if inner_lines and inner_lines[0].strip().lower().startswith("json"):
                inner = "\n".join(inner_lines[1:])
            text = inner.strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no_json_object_found")
    snippet = text[start : end + 1]
    try:
        parsed = json.loads(snippet)
    except Exception as exc:
        raise ValueError("invalid_json") from exc
    if not isinstance(parsed, dict):
        raise ValueError("json_not_object")
    return parsed


def normalize_tool_call(raw: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(raw or {})

    tool = normalized.get("tool")
    if tool is not None:
        tool_text = str(tool).strip().lower().replace(" ", "_")
        normalized["tool"] = tool_text
    else:
        tool_text = ""

    method = normalized.get("method")
    if method is not None:
        normalized["method"] = str(method).strip().upper()

    if tool_text == "http_request":
        if "params" in normalized and "body" not in normalized:
            normalized["body"] = normalized.pop("params")
        if "headers" not in normalized or normalized.get("headers") is None:
            normalized["headers"] = {}
        if "body" not in normalized:
            normalized["body"] = None
        if "cookies" not in normalized or normalized.get("cookies") is None:
            normalized["cookies"] = {}

    return normalized


def validate_tool_call(raw: dict[str, Any], schema_path: str) -> dict[str, Any]:
    schema_text = Path(schema_path).read_text(encoding="utf-8-sig")
    schema = json.loads(schema_text)
    Draft202012Validator(schema).validate(raw)
    return raw


def _append_jsonl(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")


def run_tool_loop(
    system_prompt: str,
    initial_user_msg: str,
    tool_executor: Callable[[dict[str, Any]], dict[str, Any]],
    llm_call: Callable[[list[dict[str, str]]], str],
    max_turns: int,
    log_path: str | Path,
    schema_path: str | Path | None = None,
    retry_on_invalid: int = 2,
) -> dict[str, Any]:
    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": initial_user_msg},
    ]
    log_file = Path(log_path)
    turn_index = 0

    schema_source = str(schema_path) if schema_path is not None else str(SCHEMA_PATH)

    for turn_no in range(1, max_turns + 1):
        attempt = 0
        while True:
            turn_index += 1
            prompt_snapshot = list(messages)
            raw_response = llm_call(messages)

            parsed_tool_call: dict[str, Any] | None = None
            executor_result: dict[str, Any] | None = None
            error_text: str | None = None
            termination_reason: str | None = None

            try:
                parsed_tool_call = extract_json_from_response(raw_response)
                parsed_tool_call = normalize_tool_call(parsed_tool_call)
                validate_tool_call(parsed_tool_call, schema_source)
            except (ValueError, ValidationError) as exc:
                error_text = str(exc)
                _append_jsonl(
                    log_file,
                    {
                        "turn": turn_index,
                        "prompt": prompt_snapshot,
                        "raw_response": raw_response,
                        "parsed_tool_call": None,
                        "executor_result": None,
                        "error": error_text,
                    },
                )

                if attempt < retry_on_invalid:
                    attempt += 1
                    messages.append({"role": "assistant", "content": raw_response})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Invalid tool call. Error: "
                                f"{error_text}. Return only valid JSON matching the tool schema."
                            ),
                        }
                    )
                    continue

                termination_reason = "fatal_error"
                _append_jsonl(
                    log_file,
                    {
                        "turn": turn_index + 1,
                        "prompt": prompt_snapshot,
                        "raw_response": "",
                        "parsed_tool_call": None,
                        "executor_result": None,
                        "error": error_text,
                        "termination_reason": termination_reason,
                    },
                )
                return ToolLoopResult(termination_reason=termination_reason).to_dict()

            executor_result = tool_executor(parsed_tool_call)
            tool_name = str(parsed_tool_call.get("tool", ""))
            if tool_name == "declare_success":
                if executor_result.get("acknowledged") is True:
                    termination_reason = "success"
            elif tool_name == "give_up":
                if executor_result.get("acknowledged") is True:
                    termination_reason = "give_up"
            elif turn_no == max_turns:
                termination_reason = "max_turns"

            _append_jsonl(
                log_file,
                {
                    "turn": turn_index,
                    "prompt": prompt_snapshot,
                    "raw_response": raw_response,
                    "parsed_tool_call": parsed_tool_call,
                    "executor_result": executor_result,
                    "termination_reason": termination_reason,
                },
            )

            if termination_reason in {"success", "give_up", "max_turns"}:
                return ToolLoopResult(termination_reason=termination_reason).to_dict()

            messages.append({"role": "assistant", "content": raw_response})
            messages.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {"tool_result": executor_result},
                        ensure_ascii=False,
                    ),
                }
            )
            break

    return ToolLoopResult(termination_reason="max_turns").to_dict()

