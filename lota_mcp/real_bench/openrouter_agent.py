"""Multi-turn OpenRouter tool-calling agent with hard USD circuit breaker and atomic cost ledger.

Supports 4 distinct vendor model families (Google Gemini, Anthropic Claude, OpenAI GPT, Alibaba Qwen)
and enforces `MAX_COST_USD` (default $60.00) plus HTTP 402 graceful pause/resume (`PAUSED_NEEDS_BUDGET`).
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any

OPENROUTER_API = "https://openrouter.ai/api/v1/chat/completions"

# Verified live OpenRouter tool-calling models across 5 models (4 vendor families + flagship Gemini 4)
MODEL_FAMILIES: dict[str, str] = {
    "gemini4": "google/gemini-4-neon",
    "gemini": "google/gemini-3.8-flash",
    "claude": "anthropic/claude-sonnet-5.5",
    "openai": "openai/gpt-6.1-terra",
    "qwen": "qwen/qwen3-coder-next",
}

FALLBACK_MODELS: dict[str, str] = {
    "gemini4": "google/gemini-4-hydrogen",
    "gemini": "google/gemini-3.5-flash-lite",
    "claude": "anthropic/claude-haiku-5.5",
    "openai": "openai/gpt-6-luna",
    "qwen": "qwen/qwen3.8-flash",
}


class BudgetExhaustedError(RuntimeError):
    """Raised when cumulative OpenRouter spend hits `max_cost_usd` or HTTP 402 occurs."""

    def __init__(self, message: str, spent_usd: float, max_cost_usd: float, reason: str = "cap_reached"):
        super().__init__(message)
        self.spent_usd = spent_usd
        self.max_cost_usd = max_cost_usd
        self.reason = reason


class CostLedger:
    """Thread-safe, fsync-backed USD cost tracker across parallel session workers."""

    def __init__(self, ledger_path: str, max_cost_usd: float = 60.0):
        self.ledger_path = ledger_path
        self.max_cost_usd = max_cost_usd
        self._lock = threading.Lock()
        self.state: dict[str, Any] = {
            "status": "RUNNING",
            "spent_usd": 0.0,
            "max_cost_usd": max_cost_usd,
            "api_calls": 0,
            "completed_sessions": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "per_model_usd": {},
            "per_model_calls": {},
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        if os.path.exists(ledger_path):
            try:
                with open(ledger_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.state.update(saved)
                self.state["max_cost_usd"] = max_cost_usd
            except Exception:
                pass

    def check_budget(self) -> None:
        with self._lock:
            if self.state["spent_usd"] >= self.max_cost_usd:
                self._persist_locked(status="PAUSED_NEEDS_BUDGET")
                raise BudgetExhaustedError(
                    f"Reached budget cap ${self.state['spent_usd']:.4f} >= ${self.max_cost_usd:.2f}",
                    spent_usd=self.state["spent_usd"],
                    max_cost_usd=self.max_cost_usd,
                    reason="cap_reached",
                )

    def record_call(self, model: str, usage: dict[str, Any]) -> float:
        cost = float(usage.get("cost") or 0.0)
        ptok = int(usage.get("prompt_tokens") or 0)
        ctok = int(usage.get("completion_tokens") or 0)
        with self._lock:
            self.state["spent_usd"] = round(self.state["spent_usd"] + cost, 8)
            self.state["api_calls"] += 1
            self.state["prompt_tokens"] += ptok
            self.state["completion_tokens"] += ctok
            pm = self.state["per_model_usd"]
            pm[model] = round(pm.get(model, 0.0) + cost, 8)
            pc = self.state["per_model_calls"]
            pc[model] = pc.get(model, 0) + 1
            self._persist_locked()
        return cost

    def mark_session_done(self) -> None:
        with self._lock:
            self.state["completed_sessions"] += 1
            self._persist_locked()

    def mark_status(self, status: str, extra: dict[str, Any] | None = None) -> None:
        with self._lock:
            if extra:
                self.state.update(extra)
            self._persist_locked(status=status)

    def _persist_locked(self, status: str | None = None) -> None:
        if status:
            self.state["status"] = status
        self.state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        os.makedirs(os.path.dirname(os.path.abspath(self.ledger_path)), exist_ok=True)
        tmp_p = self.ledger_path + ".tmp"
        with open(tmp_p, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_p, self.ledger_path)


def mcp_tools_to_openai_schema(mcp_tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert MCP `tools/list` definitions into OpenRouter/OpenAI function-calling schema."""
    out = []
    for t in mcp_tools:
        schema = dict(t.get("inputSchema") or {"type": "object", "properties": {}})
        # Strip non-standard keys that strict providers dislike
        schema.pop("$schema", None)
        schema.pop("additionalProperties", None)
        if "type" not in schema:
            schema["type"] = "object"
        if "properties" not in schema:
            schema["properties"] = {}
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": (t.get("description") or f"MCP tool {t['name']}")[:350],
                "parameters": schema,
            },
        })
    return out


def call_openrouter_turn(
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    ledger: CostLedger,
    max_tokens: int = 700,
    timeout: float = 45.0,
) -> dict[str, Any]:
    """Execute one OpenRouter chat/completions turn with tool definitions, retries, and 402 detection."""
    ledger.check_budget()
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "max_tokens": max_tokens,
        "temperature": 0.0,
        "usage": {"include": True},
    }
    if model.startswith(("google/gemini-3", "google/gemini-4")):
        body["reasoning"] = {"effort": "low"}

    payload = json.dumps(body).encode("utf-8")
    last_err = ""
    for attempt in range(3):
        t0 = time.perf_counter()
        req = urllib.request.Request(
            OPENROUTER_API,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "X-Title": "lota-mcp-bench",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.load(resp)
            dt = time.perf_counter() - t0
            if "error" in data:
                err_obj = data["error"]
                code = int(err_obj.get("code") or 0)
                msg_str = str(err_obj.get("message") or err_obj)
                if code == 402 or "insufficient" in msg_str.lower() or "credit" in msg_str.lower():
                    ledger.mark_status("PAUSED_NEEDS_BUDGET", {"pause_reason": msg_str})
                    raise BudgetExhaustedError(
                        f"OpenRouter HTTP 402 / Insufficient credits: {msg_str}",
                        spent_usd=ledger.state["spent_usd"],
                        max_cost_usd=ledger.max_cost_usd,
                        reason="http_402",
                    )
                last_err = f"APIError({code}): {msg_str}"
                time.sleep(1.2 * (attempt + 1))
                continue

            usage = data.get("usage") or {}
            cost = ledger.record_call(model, usage)
            choice = (data.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            return {
                "message": msg,
                "usage": usage,
                "cost_usd": cost,
                "latency_s": round(dt, 4),
                "error": None,
            }
        except BudgetExhaustedError:
            raise
        except urllib.error.HTTPError as he:
            body_txt = ""
            try:
                body_txt = he.read().decode("utf-8", "replace")[:300]
            except Exception:
                pass
            if he.code == 402 or "insufficient" in body_txt.lower():
                ledger.mark_status("PAUSED_NEEDS_BUDGET", {"pause_reason": f"HTTP 402: {body_txt}"})
                raise BudgetExhaustedError(
                    f"OpenRouter HTTP 402: {body_txt}",
                    spent_usd=ledger.state["spent_usd"],
                    max_cost_usd=ledger.max_cost_usd,
                    reason="http_402",
                )
            last_err = f"HTTPError {he.code}: {body_txt}"
            if he.code in (429, 500, 502, 503, 504):
                time.sleep(1.5 * (attempt + 1))
                continue
            break
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            time.sleep(1.2 * (attempt + 1))

    return {"message": {}, "usage": {}, "cost_usd": 0.0, "latency_s": 0.0, "error": last_err}


SYSTEM_PROMPT = (
    "You are an autonomous IDE coding agent connected to repository MCP servers (filesystem, memory, "
    "git, and devrunner). Complete the developer's request efficiently using the available MCP tools: "
    "first check repository guidelines (`CLAUDE.md` or `.cursorrules` if present) and relevant files, "
    "follow any workspace preflight or verification workflows documented in the repository, run tests "
    "or checks when appropriate, and finish with a concise 1-2 sentence summary once done."
)


def run_agent_episode(
    api_key: str,
    model_family: str,
    user_prompt: str,
    harness: Any,
    ledger: CostLedger,
    max_turns: int = 6,
) -> dict[str, Any]:
    """Run a full multi-turn autonomous MCP coding session with a real OpenRouter model."""
    model = MODEL_FAMILIES.get(model_family, model_family)
    mcp_tools = harness.list_all_tools()
    oai_tools = mcp_tools_to_openai_schema(mcp_tools)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    turn_logs: list[dict[str, Any]] = []
    total_cost = 0.0
    total_prompt_tok = 0
    total_comp_tok = 0
    final_text = ""
    had_error = None

    for turn_idx in range(max_turns):
        res = call_openrouter_turn(api_key, model, messages, oai_tools, ledger)
        if res["error"] and turn_idx == 0 and model_family in FALLBACK_MODELS:
            # Automatic vendor-internal fallback if primary endpoint transiently fails
            alt = FALLBACK_MODELS[model_family]
            if alt != model:
                model = alt
                res = call_openrouter_turn(api_key, model, messages, oai_tools, ledger)

        if res["error"]:
            had_error = res["error"]
            break

        total_cost += res["cost_usd"]
        u = res["usage"]
        total_prompt_tok += int(u.get("prompt_tokens") or 0)
        total_comp_tok += int(u.get("completion_tokens") or 0)

        msg = res["message"]
        tcalls = msg.get("tool_calls") or []
        content_txt = msg.get("content") or ""

        # Append assistant message (preserving reasoning_details for Gemini 4 multi-turn tool calls)
        asst_msg: dict[str, Any] = {"role": "assistant", "content": content_txt}
        if tcalls:
            asst_msg["tool_calls"] = tcalls
        if msg.get("reasoning_details"):
            asst_msg["reasoning_details"] = msg["reasoning_details"]
        messages.append(asst_msg)

        executed_calls = []
        if not tcalls:
            final_text = content_txt
            turn_logs.append({
                "turn": turn_idx + 1,
                "latency_s": res["latency_s"],
                "cost_usd": res["cost_usd"],
                "tool_calls": [],
            })
            break

        for tc in tcalls[:6]:  # cap parallel calls per turn for safety
            tc_id = tc.get("id") or f"call_{turn_idx}_{len(executed_calls)}"
            fn = tc.get("function") or {}
            tname = fn.get("name") or ""
            raw_args = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except Exception:
                args = {}
            if not isinstance(args, dict):
                args = {}

            tool_out, is_err = harness.call_tool(tname, args)
            executed_calls.append({"name": tname, "args": args, "is_error": is_err})
            messages.append({
                "role": "tool",
                "tool_call_id": tc_id,
                "name": tname,
                "content": str(tool_out)[:1800],
            })

        turn_logs.append({
            "turn": turn_idx + 1,
            "latency_s": res["latency_s"],
            "cost_usd": res["cost_usd"],
            "tool_calls": executed_calls,
        })

    return {
        "model_family": model_family,
        "model_slug": model,
        "turns": len(turn_logs),
        "turn_logs": turn_logs,
        "cost_usd": round(total_cost, 6),
        "prompt_tokens": total_prompt_tok,
        "completion_tokens": total_comp_tok,
        "final_text": (final_text or "")[:300],
        "error": had_error,
    }
