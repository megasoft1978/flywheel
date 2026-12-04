#!/usr/bin/env python3
"""Concurrency / cache / tool-call / plan-JSON probe for a local OpenAI server.

Stdlib only. Appends CSV rows to --out. Run the server separately.
Every request carries the same sampling settings (temperature, top_p, top_k,
thinking off) and each row records them. A response without usage, an SSE
error event, or a decode window that is too short fails that request, so the
row shows it as an error instead of a made-up token count.
"""
import argparse
import csv
import json
import os
import random
import re
import subprocess
import threading
import time
import urllib.request

FIELDS = ["engine", "model", "test", "conc", "run", "ok", "errors", "truncated",
          "wall_s", "prompt_tok", "completion_tok", "reasoning_chunks",
          "agg_decode_tps", "req_decode_tps", "ttft_s", "cached_tok", "valid", "total",
          "temperature", "top_p", "top_k", "thinking", "thinking_cap",
          "phys_footprint_peak_gb", "note"]

MIN_WINDOW_S = 0.2  # shorter first..last windows give meaningless tps

WORDS = ("task graph worker plan gate merge branch diff token cache slot queue "
         "planner review test build file function module error retry").split()

TOOLS = [
    {"type": "function", "function": {
        "name": "read_file", "description": "Read a file",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string"}, "offset": {"type": "integer"}},
            "required": ["path"]}}},
    {"type": "function", "function": {
        "name": "bash", "description": "Run a shell command",
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string"}}, "required": ["command"]}}},
]

PLAN_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["tasks"],
    "properties": {"tasks": {"type": "array", "minItems": 2, "maxItems": 8, "items": {
        "type": "object", "additionalProperties": False,
        "required": ["id", "title", "objective", "files_owned", "deps", "acceptance", "risk"],
        "properties": {
            "id": {"type": "string"}, "title": {"type": "string"},
            "objective": {"type": "string"},
            "files_owned": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 3},
            "deps": {"type": "array", "items": {"type": "string"}},
            "acceptance": {"type": "string"},
            "risk": {"type": "string", "enum": ["low", "high"]}}}}},
}

GOALS = [
    "Add CSV export to the invoices page with a date range filter",
    "Add rate limiting to the public API with tests",
    "Replace the homegrown config loader with a typed schema loader",
    "Add soft delete and restore to the orders service",
    "Add dark mode to the settings screen",
    "Stream NDJSON responses from the reports endpoint",
    "Add optimistic updates to the todo list with rollback",
    "Add an audit log for admin actions",
    "Add pagination to the user search",
    "Add retry with backoff to the webhook sender",
]


def prefix(tokens, nonce):
    rng = random.Random(7)
    body = " ".join(rng.choice(WORDS) for _ in range(int(tokens * 0.8)))
    return f"Session {nonce}. Project notes follow.\n{body}\n"


def payload(args, messages, max_tokens, stream=False, **extra):
    body = {"model": args.model, "messages": messages, "max_tokens": max_tokens,
            "temperature": args.temperature, "top_p": args.top_p, "top_k": args.top_k,
            "chat_template_kwargs": {"enable_thinking": args.thinking == "on"}}
    if stream:
        body.update(stream=True, stream_options={"include_usage": True})
    body.update(extra)
    return body


def post(base, body, timeout):
    req = urllib.request.Request(base + "/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=timeout)


def require_usage(usage):
    if not isinstance(usage, dict) or not isinstance(usage.get("completion_tokens"), int) \
            or not isinstance(usage.get("prompt_tokens"), int):
        raise RuntimeError("no usage")
    return usage


def complete(args, body):
    """Non-streaming call; returns choices[0]. Fails on error bodies and missing usage."""
    with post(args.base, body, args.timeout) as resp:
        data = json.load(resp)
    if "error" in data or not data.get("choices"):
        raise RuntimeError("api error: " + str(data.get("error", "no choices"))[:80])
    require_usage(data.get("usage"))
    return data["choices"][0]


def stream_one(args, messages, max_tokens):
    t0 = time.time()
    first = last = None
    usage = None
    finish = ""
    reasoning = 0
    with post(args.base, payload(args, messages, max_tokens, stream=True), args.timeout) as resp:
        for raw in resp:
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("event: error"):
                raise RuntimeError("sse error event")
            if not line.startswith("data:") or line == "data: [DONE]":
                continue
            data = json.loads(line[5:])
            if "error" in data:
                raise RuntimeError("sse error: " + str(data["error"])[:80])
            if data.get("usage"):
                usage = data["usage"]
            for choice in data.get("choices") or []:
                finish = choice.get("finish_reason") or finish
                d = choice.get("delta") or {}
                if d.get("reasoning_content") or d.get("reasoning"):
                    reasoning += 1
                if d.get("content") or d.get("reasoning_content") or d.get("reasoning"):
                    last = time.time()
                    first = first or last
    if first is None:
        raise RuntimeError("no tokens")
    usage = require_usage(usage)
    details = usage.get("prompt_tokens_details") or {}
    return {"t0": t0, "first": first, "last": last, "out": usage["completion_tokens"],
            "in": usage["prompt_tokens"], "cached": details.get("cached_tokens", ""),
            "finish": finish, "reasoning": reasoning}


def fan_out(n, fn):
    results, errors = [None] * n, []

    def run(i):
        try:
            results[i] = fn(i)
        except Exception as exc:  # record, don't abort the matrix
            errors.append(f"{type(exc).__name__}: {exc}"[:120])

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return [r for r in results if r], errors


def mean(xs):
    return round(sum(xs) / len(xs), 3) if xs else ""


def speed(args, conc, run, nonce, test, suffix=""):
    system = prefix(args.prefix, nonce)  # one prefix, shared by every worker in this fan-out

    def one(i):
        user = f"Worker {i}{suffix}: write a {args.max_tokens}-token explanation of task {i} and its tests."
        r = stream_one(args, [{"role": "system", "content": system},
                              {"role": "user", "content": user}], args.max_tokens)
        if r["out"] < 2 or r["last"] - r["first"] < MIN_WINDOW_S:
            raise RuntimeError("decode window too short")
        return r

    ok, errors = fan_out(conc, one)
    row = {"test": test, "conc": conc, "run": run, "ok": len(ok), "errors": len(errors),
           "truncated": sum(r["finish"] == "length" for r in ok),
           "reasoning_chunks": sum(r["reasoning"] for r in ok),
           "note": errors[0] if errors else ""}
    if ok and not errors:  # any failed request fails the row: no throughput from a partial fan-out
        start = min(r["t0"] for r in ok)
        first = min(r["first"] for r in ok)
        end = max(r["last"] for r in ok)
        row.update(wall_s=round(end - start, 2),
                   prompt_tok=sum(r["in"] for r in ok),
                   completion_tok=sum(r["out"] for r in ok),
                   agg_decode_tps=round(sum(r["out"] - 1 for r in ok) / (end - first), 1),
                   req_decode_tps=mean([(r["out"] - 1) / (r["last"] - r["first"]) for r in ok]),
                   ttft_s=mean([r["first"] - r["t0"] for r in ok]),
                   cached_tok=ok[0]["cached"])
    return row


def tool_probe(args, n, test="tool_calls"):
    valid, truncated, errors, bad = 0, 0, [], []
    for i in range(n):
        body = payload(args, [{"role": "user", "content":
                               f"Show me lines from src/mod{i}.ts using a tool. Call exactly one tool."}],
                       2048, tools=TOOLS)
        try:
            choice = complete(args, body)
            truncated += choice.get("finish_reason") == "length"
            calls = choice["message"].get("tool_calls") or []
            if not calls:
                bad.append("no_tool_call")
                continue
            call = calls[0]["function"]
            a = json.loads(call["arguments"])
            if (call["name"] == "read_file" and "path" in a) or (call["name"] == "bash" and "command" in a):
                valid += 1
            else:
                bad.append("bad_args")
        except Exception as exc:
            errors.append(type(exc).__name__)
    return {"test": test, "conc": 1, "valid": valid, "total": n, "truncated": truncated,
            "errors": len(errors), "note": ",".join(sorted(set(errors + bad)))[:120]}


def plan_error(text):
    """Strict check on the raw text: the schema object itself, no fences, no prose.

    Returns "" when valid, else the first failing reason.
    """
    try:
        obj = json.loads(text)
    except ValueError:
        return "not_json"
    if not isinstance(obj, dict) or set(obj) != {"tasks"}:
        return "top_level"
    tasks = obj["tasks"]
    spec = PLAN_SCHEMA["properties"]["tasks"]
    if not isinstance(tasks, list) or not spec["minItems"] <= len(tasks) <= spec["maxItems"]:
        return "task_count"
    need = set(spec["items"]["required"])
    for t in tasks:
        if not isinstance(t, dict) or set(t) != need:
            return "task_keys"
        if not all(isinstance(t[k], str) for k in ("id", "title", "objective", "acceptance")):
            return "task_types"
        files, deps = t["files_owned"], t["deps"]
        if not (isinstance(files, list) and 1 <= len(files) <= 3 and all(isinstance(x, str) for x in files)):
            return "files_owned"
        if not (isinstance(deps, list) and all(isinstance(x, str) for x in deps)):
            return "deps"
        if t["risk"] not in ("low", "high"):
            return "risk"
    ids = [t["id"] for t in tasks]
    if len(set(ids)) != len(ids):
        return "dup_ids"
    for t in tasks:
        if not set(t["deps"]) <= set(ids) - {t["id"]}:
            return "bad_deps"
    return ""


def plan_probe(args, n, test="plan_json"):
    valid, truncated, errors, bad = 0, 0, [], []
    save = args.out + f".plans-{args.engine}.jsonl"
    for i in range(n):
        goal = GOALS[i % len(GOALS)]
        body = payload(args, [{"role": "user", "content":
                               "Split this goal into 2-8 small tasks as JSON with key 'tasks'. "
                               "Each task: id, title, objective, files_owned (1-3), deps (ids), "
                               f"acceptance (shell command), risk (low|high). Goal: {goal}"}],
                       6000, response_format={"type": "json_schema", "json_schema": {
                           "name": "plan", "strict": True, "schema": PLAN_SCHEMA}})
        try:
            choice = complete(args, body)
            truncated += choice.get("finish_reason") == "length"
            text = choice["message"].get("content") or ""
            with open(save, "a") as f:
                f.write(json.dumps({"goal": goal, "content": text}) + "\n")
            why = plan_error(text)
            if why:
                bad.append(why)
            else:
                valid += 1
        except Exception as exc:
            errors.append(type(exc).__name__)
    return {"test": test, "conc": 1, "valid": valid, "total": n, "truncated": truncated,
            "errors": len(errors), "note": ",".join(sorted(set(errors + bad)))[:120]}


def footprint_peak_gb(pid):
    """Kernel-tracked phys_footprint_peak of the server, from `footprint`."""
    if not pid:
        return ""
    try:
        out = subprocess.run(["footprint", "-p", str(pid), "-f", "bytes"], capture_output=True,
                             text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"phys_footprint_peak:\s*(\d+)", out)
    return round(int(m.group(1)) / 1e9, 2) if m else ""


def emit(args, row):
    row.update(engine=args.engine, model=args.model, temperature=args.temperature,
               top_p=args.top_p, top_k=args.top_k, thinking=args.thinking,
               thinking_cap=args.thinking_cap, phys_footprint_peak_gb=footprint_peak_gb(args.server_pid))
    new = not os.path.exists(args.out)
    if not new:
        with open(args.out, newline="") as f:
            if next(csv.reader(f), []) != FIELDS:
                raise SystemExit(f"{args.out} has an older header; move it aside first")
    with open(args.out, "a", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)
    print(json.dumps(row), flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8313/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--engine", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--server-pid", type=int, default=0)
    ap.add_argument("--conc", default="1,2,4")
    ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--prefix", type=int, default=6000)
    ap.add_argument("--max-tokens", type=int, default=400)
    ap.add_argument("--probes", type=int, default=50)
    ap.add_argument("--plan-probes", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--temperature", type=float, default=1.0)
    ap.add_argument("--top-p", type=float, default=0.95)
    ap.add_argument("--top-k", type=int, default=20)
    ap.add_argument("--thinking", choices=["off", "on"], default="off")
    ap.add_argument("--thinking-cap", default="none", help="server-side thinking budget, recorded only")
    args = ap.parse_args()

    # warm-up so model load does not count; a failed warm-up fails the whole arm
    try:
        stream_one(args, [{"role": "system", "content": "hi"}, {"role": "user", "content": "say ok"}], 16)
    except Exception as exc:
        emit(args, {"test": "warmup", "conc": 1, "run": 0, "ok": 0, "errors": 1,
                    "note": f"{type(exc).__name__}: {exc}"[:120]})
        raise SystemExit(1)
    # cache: cold prefix, same prefix with a different suffix, then a new prefix nonce
    base_nonce = f"{args.engine}-{time.time_ns()}"
    cold = base_nonce + "-cold"
    emit(args, speed(args, 1, 0, cold, "cache_cold"))
    emit(args, speed(args, 1, 0, cold, "cache_warm", suffix=" (second pass)"))
    emit(args, speed(args, 1, 0, base_nonce + "-nonce", "cache_nonce"))
    # speed: fresh prefix per run, shared across the fan-out
    for conc in [int(c) for c in args.conc.split(",")]:
        for run in range(1, args.runs + 1):
            emit(args, speed(args, conc, run, f"{base_nonce}-c{conc}-r{run}", "speed"))
    # one smoke request per probe before the full set; a smoke error skips the full set
    tool_ok = plan_ok = False
    if args.probes:
        row = tool_probe(args, 1, "tool_smoke")
        emit(args, row)
        tool_ok = row["errors"] == 0 and row["valid"] == 1
    if args.plan_probes:
        row = plan_probe(args, 1, "plan_smoke")
        emit(args, row)
        plan_ok = row["errors"] == 0 and row["valid"] == 1
    if args.probes and tool_ok:
        emit(args, tool_probe(args, args.probes))
    elif args.probes:
        print("SMOKE FAILED: tool probes skipped", flush=True)
    if args.plan_probes and plan_ok:
        emit(args, plan_probe(args, args.plan_probes))
    elif args.plan_probes:
        print("SMOKE FAILED: plan probes skipped", flush=True)


if __name__ == "__main__":
    main()
