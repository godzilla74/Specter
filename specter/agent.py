"""Ollama tool-calling loop.

Keeps a running message history, dispatches tool calls to the registry,
feeds results back, and returns the model's final text for a given turn.
"""
from __future__ import annotations

import json
import re

import ollama

from . import config, schemas
from .dbg import logger as _log
from .tools import REGISTRY, ToolContext


def _extract_json(raw: str) -> dict | None:
    raw = raw.strip()
    # strip code fences if present
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.I | re.M).strip()
    try:
        return json.loads(raw)
    except Exception:
        pass
    # grab the first balanced {...}
    start = raw.find("{")
    if start == -1:
        return None
    depth = 0
    for i in range(start, len(raw)):
        if raw[i] == "{":
            depth += 1
        elif raw[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(raw[start:i + 1])
                except Exception:
                    return None
    return None


def _parse_react(text: str):
    """Return ('final', answer) | ('action', name, args) | ('action_bad', name) | None.

    An Action always takes priority: chat models often hallucinate their own
    'Observation:' and 'Final Answer:' in the same message. We run the real tool
    and ignore anything the model wrote after the Action Input JSON.
    """
    mact = re.search(r"(?is)Action:\s*([A-Za-z_][A-Za-z0-9_]*)", text)
    mfin = re.search(r"(?is)Final Answer:\s*(.+)$", text)
    if mact and (mfin is None or mact.start() < mfin.start()):
        name = mact.group(1).strip()
        tail = text[mact.end():]
        mi = re.search(r"(?is)Action Input:\s*(.+?)(?:\n\s*Observation:|\n\s*Final Answer:|$)", tail)
        if not mi:
            return ("action_bad", name)
        args = _extract_json(mi.group(1))
        if args is None:
            return ("action_bad", name)
        return ("action", name, args)
    if mfin:
        return ("final", mfin.group(1).strip())
    return None


class Agent:
    def __init__(self, ctx: ToolContext, model: str | None = None,
                 host: str | None = None) -> None:
        self.ctx = ctx
        self.model = model or ctx.settings.model
        self.client = ollama.Client(host=host or config.OLLAMA_HOST,
                                    timeout=config.OLLAMA_TIMEOUT)
        self.messages: list[dict] = [
            {"role": "system", "content": schemas.SYSTEM_PROMPT}
        ]

    def _dispatch(self, name: str, args: dict) -> dict:
        _log.debug("dispatch %s args=%s", name, args)
        entry = REGISTRY.get(name)
        if not entry:
            _log.debug("unknown tool %s", name)
            return {"error": f"unknown tool {name}"}
        func, _is_active = entry
        try:
            res = func(self.ctx, **args)
            _log.debug("result %s -> %s", name, json.dumps(res, default=str)[:300])
            return res
        except Exception as e:
            _log.debug("tool %s raised %s: %s", name, type(e).__name__, e)
            return {"error": f"{type(e).__name__}: {e}"}

    def chat(self, user_text: str, on_tool=None, on_result=None, max_rounds: int = 10) -> str:
        """Run one user turn to completion. Uses ReAct text protocol when the
        model lacks native tool-calling (settings.react_mode), else native."""
        # Bound context across turns: Specter's state lives in the DB, not the chat,
        # so old history only bloats the prompt and slows every inference. Keep the
        # system message plus a short recent tail.
        if len(self.messages) > 13:
            _log.debug("trimming history %d -> 13 messages", len(self.messages))
            self.messages = [self.messages[0]] + self.messages[-12:]
        try:
            if self.ctx.settings.react_mode:
                return self._chat_react(user_text, on_tool, on_result, max_rounds)
            try:
                return self._chat_native(user_text, on_tool, on_result, max_rounds)
            except Exception as e:
                if "tool" in str(e).lower() and "support" in str(e).lower():
                    # model can't do native tools -> fall back to ReAct for this session
                    self.ctx.settings.react_mode = True
                    return self._chat_react(user_text, on_tool, on_result, max_rounds)
                raise
        except Exception as e:
            en = type(e).__name__.lower()
            if "timeout" in en or "timeout" in str(e).lower():
                t = int(config.OLLAMA_TIMEOUT)
                _log.debug("llm timeout after %ss: %s", t, e)
                return (f"The model '{self.ctx.settings.model}' did not respond within "
                        f"{t}s. It is likely too large/slow for this machine (running on "
                        f"CPU or swapping) or Ollama is stuck. Try a smaller/faster model, "
                        f"check `ollama ps`, or raise SPECTER_LLM_TIMEOUT.")
            raise

    def _chat_native(self, user_text: str, on_tool=None, on_result=None, max_rounds: int = 10) -> str:
        self.messages[0] = {"role": "system", "content": schemas.SYSTEM_PROMPT}
        self.messages.append({"role": "user", "content": user_text})
        model = self.ctx.settings.model or self.model
        seen: dict[str, int] = {}
        stop = False
        for _rnd in range(max_rounds):
            _log.debug("native call #%d model=%s msgs=%d", _rnd + 1, model, len(self.messages))
            resp = self.client.chat(model=model, messages=self.messages,
                                    tools=schemas.TOOLS,
                                    options={"temperature": 0.3})
            msg = resp["message"]
            self.messages.append(msg)
            calls = msg.get("tool_calls") or []
            _log.debug("native resp: %d tool_calls, content=%r",
                       len(calls), (msg.get("content") or "")[:200])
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
                sig = name + json.dumps(args, sort_keys=True, default=str)
                seen[sig] = seen.get(sig, 0) + 1
                if seen[sig] >= 2:
                    _log.debug("native early-stop: repeated %s", name)
                    stop = True
                    break  # repeating the same call -> stop and summarize
                if on_tool:
                    on_tool(name, args)
                result = self._dispatch(name, args)
                if on_result:
                    on_result(name, result)
                self.messages.append({
                    "role": "tool", "name": name,
                    "content": json.dumps(result, default=str)[:12000],
                })
            if stop:
                break
        # round budget exhausted: force a tools-free summary so the turn still lands
        try:
            final = self.client.chat(model=model, messages=self.messages,
                                     options={"temperature": 0.3})
            return (final["message"].get("content")
                    or "(stopped after many tool calls; no summary produced)")
        except Exception as e:
            return f"(stopped after {max_rounds} tool rounds: {type(e).__name__})"


    def _chat_react(self, user_text: str, on_tool=None, on_result=None, max_rounds: int = 10) -> str:
        self.messages[0] = {"role": "system", "content": schemas.react_system()}
        self.messages.append({"role": "user", "content": user_text})
        model = self.ctx.settings.model or self.model
        seen: dict[str, int] = {}
        for _rnd in range(max_rounds):
            _log.debug("react call #%d model=%s msgs=%d", _rnd + 1, model, len(self.messages))
            resp = self.client.chat(model=model, messages=self.messages,
                                    options={"temperature": 0.3})
            content = resp["message"].get("content", "")
            self.messages.append({"role": "assistant", "content": content})
            _log.debug("react raw: %r", content[:400])
            parsed = _parse_react(content)
            _log.debug("react parsed: %s", (parsed[0] if parsed else None) if not (parsed and parsed[0]=="action") else f"action {parsed[1]} {parsed[2]}")
            if parsed is None:
                return content  # model answered in prose, no action
            if parsed[0] == "final":
                return parsed[1]
            if parsed[0] == "action_bad":
                self.messages.append({"role": "user", "content":
                    "Observation: could not parse your Action. Reply with exactly "
                    "one Action and an 'Action Input:' line of valid one-line JSON, "
                    "or 'Final Answer:'."})
                continue
            _, name, args = parsed
            sig = name + json.dumps(args, sort_keys=True, default=str)
            seen[sig] = seen.get(sig, 0) + 1
            if seen[sig] >= 2:
                _log.debug("react early-stop: repeated %s", name)
                break  # repeating the same call -> stop and summarize what we have
            if on_tool:
                on_tool(name, args)
            result = self._dispatch(name, args)
            if on_result:
                on_result(name, result)
            obs = json.dumps(result, default=str)[:6000]
            self.messages.append({"role": "user", "content": f"Observation: {obs}"})
        try:
            final = self.client.chat(model=model, messages=self.messages + [
                {"role": "user", "content": "Stop using tools and give your Final Answer now."}],
                options={"temperature": 0.3})
            c = final["message"].get("content", "")
            m = re.search(r"(?is)Final Answer:\s*(.+)$", c)
            return m.group(1).strip() if m else (c or "(stopped after many tool rounds)")
        except Exception as e:
            return f"(stopped after {max_rounds} ReAct rounds: {type(e).__name__})"
