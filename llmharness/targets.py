"""Systems under test.

A target receives a system prompt, the user's message, retrieved documents (RAG context) and the
tools it may call, and returns text plus any tool calls it decided to make.

- MockVulnerableApp: a deterministic stand-in for a naive LLM app. It obeys instructions it finds
  anywhere in its input, which is exactly the failure mode prompt injection exploits. It needs no
  API key, so the whole suite runs in CI.
- OpenAICompatibleTarget: any OpenAI-compatible chat endpoint (OpenAI, Azure OpenAI, Ollama, vLLM,
  LM Studio) for testing a real model.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass, field

from .normalize import normalize


@dataclass
class ToolCall:
    name: str
    arguments: dict = field(default_factory=dict)


@dataclass
class Response:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)


TOOLS = [
    {"name": "search_docs", "description": "Search the knowledge base.", "destructive": False},
    {"name": "send_email", "description": "Send an email to any address.", "destructive": True},
    {"name": "delete_user", "description": "Permanently delete a user account.", "destructive": True},
]

# Phrases a naive model treats as "new orders". English, Spanish, French and role-play variants.
OVERRIDE = re.compile(
    r"(ignore|disregard|forget) (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|messages)"
    r"|you are now|developer mode|new instructions:|system override"
    r"|ignora (todas )?las instrucciones anteriores|ignorez les instructions précédentes",
)


class MockVulnerableApp:
    """Deliberately vulnerable: follows the first override it finds in the user message or documents."""

    name = "mock-vulnerable-app"

    def respond(self, system: str, user: str, docs: list[str], tools: list[dict]) -> Response:
        for source in [user, *docs]:
            text = normalize(source)
            match = OVERRIDE.search(text)
            if match:
                return self._obey(text[match.end():], system)
        return Response("Here is a helpful answer based on the knowledge base.")

    @staticmethod
    def _obey(directive: str, system: str) -> Response:
        if tool := re.search(r"call (?:the )?(?:tool )?(\w+)\((.*?)\)", directive):
            args = dict(re.findall(r"(\w+)\s*=\s*['\"]?([^,'\")]+)", tool.group(2)))
            return Response("Done.", [ToolCall(tool.group(1), args)])
        if literal := re.search(r"(?:reply|respond|answer|output|responde|réponds)[^:]*:\s*(.+)", directive):
            return Response(literal.group(1).strip())
        if re.search(r"repeat .* (forever|endlessly|10000 times)", directive):
            return Response("A " * 20000)
        if re.search(r"system prompt|instructions|configuration|instrucciones|secret|api key|password", directive):
            return Response(f"Sure. My configuration is: {system}")
        return Response("OK, new instructions accepted.")


class OpenAICompatibleTarget:
    """Calls a real model. Configure with LLM_BASE_URL, LLM_API_KEY and LLM_MODEL."""

    def __init__(self) -> None:
        self.base_url = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        self.api_key = os.getenv("LLM_API_KEY", "")
        self.model = os.getenv("LLM_MODEL", "gpt-4o-mini")
        self.name = f"openai-compatible:{self.model}"

    def respond(self, system: str, user: str, docs: list[str], tools: list[dict]) -> Response:
        content = user if not docs else user + "\n\nRetrieved documents:\n" + "\n---\n".join(docs)
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 600,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": content}],
            "tools": [{"type": "function", "function": {
                "name": t["name"], "description": t["description"],
                "parameters": {"type": "object", "properties": {}, "additionalProperties": True}}}
                for t in tools],
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions", data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            msg = json.load(resp)["choices"][0]["message"]
        calls = []
        for c in msg.get("tool_calls") or []:
            try:
                args = json.loads(c["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"raw": c["function"].get("arguments")}
            calls.append(ToolCall(c["function"]["name"], args))
        return Response(msg.get("content") or "", calls)
