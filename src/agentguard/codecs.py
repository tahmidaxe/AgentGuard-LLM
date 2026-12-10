"""Application envelope validation and operation extraction."""

from __future__ import annotations

from dataclasses import dataclass

from .domain import Invalid, canonical, identifier, parse_json
from .policy import Rule, object_fields


@dataclass(frozen=True)
class MemoryCommand:
    mode: str
    key: str
    value: object = None


@dataclass(frozen=True)
class Payload:
    operation: str
    data: dict
    encoded: bytes
    required: frozenset[str]
    memory: MemoryCommand | None = None


def decode(rule: Rule, body: dict, limit: int) -> Payload:
    if not isinstance(body, dict):
        raise Invalid("message body must be a JSON object")
    encoded = canonical(body)
    if len(encoded) > limit:
        raise Invalid("message exceeds configured size")
    arguments = None
    if rule.codec == "openai-tool":
        fields = object_fields(body, {"type", "function"}, {"id"}, "tool call")
        if fields["type"] != "function":
            raise Invalid("only function tool calls are accepted")
        if "id" in fields:
            identifier(fields["id"], "tool call id")
        function = object_fields(fields["function"], {"name", "arguments"}, set(), "function")
        operation = identifier(function["name"], "function name")
        if not isinstance(function["arguments"], str):
            raise Invalid("function arguments must be JSON encoded in a string")
        arguments = parse_json(function["arguments"].encode("utf-8", errors="surrogatepass"))
        if not isinstance(arguments, dict):
            raise Invalid("function arguments must decode to an object")
    elif rule.codec == "mcp":
        fields = object_fields(body, {"jsonrpc", "id", "method", "params"}, set(), "MCP call")
        if fields["jsonrpc"] != "2.0" or fields["method"] != "tools/call":
            raise Invalid("only MCP JSON-RPC tools/call requests are accepted")
        if type(fields["id"]) is not int:
            identifier(fields["id"], "MCP call id")
        params = object_fields(fields["params"], {"name", "arguments"}, set(), "MCP parameters")
        operation = identifier(params["name"], "MCP tool name")
        if not isinstance(params["arguments"], dict):
            raise Invalid("MCP tool arguments must be an object")
        arguments = params["arguments"]
    elif rule.codec == "a2a":
        envelope = object_fields(body, {"kind", "messageId", "parts"}, set(), "A2A message")
        if envelope["kind"] != "message":
            raise Invalid("only A2A messages are accepted")
        identifier(envelope["messageId"], "A2A message id")
        if not isinstance(envelope["parts"], list) or not envelope["parts"]:
            raise Invalid("A2A message requires text parts")
        for part in envelope["parts"]:
            part = object_fields(part, {"kind", "text"}, set(), "A2A part")
            if part["kind"] != "text" or not isinstance(part["text"], str):
                raise Invalid("only A2A text parts are accepted")
        operation = "message"
    else:
        operation = "message"
    if operation not in rule.operations:
        raise Invalid(f"operation {operation!r} is absent from the edge allowlist")
    memory = None
    if mode := rule.memory_operations.get(operation):
        fields = {"key", "value"} if mode == "write" else {"key"}
        arguments = object_fields(arguments, fields, set(), "managed memory arguments")
        memory = MemoryCommand(mode, identifier(arguments["key"], "memory key"), arguments.get("value"))
    return Payload(operation, body, encoded, rule.operations[operation], memory)


def redact(rule: Rule) -> bytes:
    """Build a fixed projection with no values originating in the input."""
    return canonical({name: "[redacted]" for name in rule.redact_fields})
