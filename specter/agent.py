"""Ollama tool-calling loop.

Keeps a running message history, dispatches tool calls to the registry,
feeds results back, and returns the model's final text for a given turn.
"""
from __future__ import annotations

import json

import ollama

from . import config, schemas
from .tools import REGISTRY, ToolContext


class Agent:
    def __init__(self, ctx: ToolContext, model: str | None = None,
                 host: str | None = None) -> None:
        self.ctx = ctx
        self.model = model or ctx.settings.model
        self.client = ollama.Client(host=host or config.OLLAMA_HOST)
        self.messages: list[dict] = [
            {"role": "system", "content": schemas.SYSTEM_PROMPT}
        ]

    def _dispatch(self, name: str, args: dict) -> dict:
        entry = REGISTRY.get(name)
        if not entry:
            return {"error": f"unknown tool {name}"}
        func, _is_active = entry
        try:
            return func(self.ctx, **args)
        except Exception as e:
            # scope/approval refusals and bad args all surface here as data
            return {"error": f"{type(e).__name__}: {e}"}

    def chat(self, user_text: str, on_tool=None, max_rounds: int = 20) -> str:
        """Run one user turn to completion (through any tool calls)."""
        self.messages.append({"role": "user", "content": user_text})
        model = self.ctx.settings.model or self.model
        seen: dict[str, int] = {}
        for _ in range(max_rounds):
            resp = self.client.chat(model=model, messages=self.messages,
                                    tools=schemas.TOOLS,
                                    options={"temperature": 0.3})
            msg = resp["message"]
            self.messages.append(msg)
            calls = msg.get("tool_calls") or []
            if not calls:
                return msg.get("content", "")
            for call in calls:
                fn = call["function"]
                name = fn["name"]
                args = fn.get("arguments") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except Exception:
                        args = {}
                if on_tool:
                    on_tool(name, args)
                sig = name + json.dumps(args, sort_keys=True, default=str)
                seen[sig] = seen.get(sig, 0) + 1
                if seen[sig] >= 3:
                    # model is stuck repeating the same call; feed it back a nudge
                    result = {"error": "You already called this with identical "
                              "arguments and the result has not changed. Stop "
                              "repeating it. If a tool returned an error (e.g. no "
                              "sessions defined), tell the operator what is needed "
                              "instead of retrying. Otherwise summarize your findings."}
                else:
                    result = self._dispatch(name, args)
                self.messages.append({
                    "role": "tool", "name": name,
                    "content": json.dumps(result, default=str)[:12000],
                })
        # round budget exhausted: force a tools-free summary so the turn still lands
        try:
            final = self.client.chat(model=model, messages=self.messages,
                                     options={"temperature": 0.3})
            return (final["message"].get("content")
                    or "(stopped after many tool calls; no summary produced)")
        except Exception as e:
            return f"(stopped after {max_rounds} tool rounds: {type(e).__name__})"
