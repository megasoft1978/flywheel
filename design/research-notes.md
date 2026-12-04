# Research notes C2-S1 (2026-12-04)

Web and local reads only; nothing was started or benchmarked. [unverified] = secondary source, search snippet or inference. Web pages were read through a summarising fetcher, so re-check exact strings before hard-coding.

## 1. Model settings

**Sampling** (Qwen4, Qwen3.8-27B, Flash-Next: same values)
- Thinking: temperature 1.0, top_p 0.95, top_k 20, min_p 0, presence_penalty 0, repetition_penalty 1.0.
- Non-thinking: 0.7 / 0.80 / 20, min_p 0, presence_penalty 1.5, repetition_penalty 1.0.
- Cards: https://huggingface.co/Qwen/Qwen4-35B-A3B , https://huggingface.co/Qwen/Qwen3.8-27B , https://huggingface.co/Qwen/Qwen3.8-Flash-Next

**Thinking control differs per model**

| Model | reasoning_effort | default | off switch |
|---|---|---|---|
| Qwen4-35B-A3B | xhigh, high, low, off | high | `off` or `enable_thinking=false` |
| Qwen3.8-27B | xhigh, medium, low | xhigh | `enable_thinking=false` |
| Flash-Next | xhigh, medium, low | xhigh | `enable_thinking` (default true) |
| DeepSeek V4.1-Flash | 1-100; low=50, high=75, max=100 | high | `thinking_mode="chat"` |

- Templates raise an error on an unknown effort: `medium` fails on Qwen4, `high` fails on Qwen3.8. Qwen4 also rejects conflicting `enable_thinking`/effort pairs. Local proof: template inside `~/models/qwen4-35b-gguf/Qwen4-35B-A3B-UD-Q4_K_XL-00001-of-00002.gguf`; `~/.cache/huggingface/hub/models--uub336--Qwen3.8-27B-pi-mlx-4bit/snapshots/57b8186f92277b36c26b5a1af8194c751c4983f6/chat_template.jinja` (line 47).
- `preserve_thinking` is on by default (the three Qwen cards); the 3.8 cards advise keeping it for agents.
- All three cards warn that lower effort can raise total agent time through failures and retries.

**Tool format**
- Qwen4 and Qwen3.8: `<tool_call><function=NAME><parameter=P>value</parameter></function></tool_call>`, free text allowed before the call, none after (local templates above). This is XML-like, not JSON.
- Parser names: Flash-Next recipes use `qwen3_coder` + reasoning parser `qwen3` (https://recipes.vllm.ai/Qwen/Qwen3.8-Flash-Next) [unverified]. The Qwen4 and 27B cards name no parser.
- DeepSeek: DSML blocks (`<｜DSML｜ calls>` / `invoke` / `parameter string="true|false"`); no Jinja template, use `encoding.py` (https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash/raw/main/encoding/README.md).

**Other**
- Qwen4: 35B total / 3B active, plus 20B n-gram embedding and 2B MTP; 1,048,576 native context. Local files: 36.2 GB UD-Q4_K_XL + 2.0 GB MTP (`~/models/qwen4-35b-gguf/files.txt`).
- Qwen3.8-27B: 262,144 native context; local `generation_config.json` matches the thinking values.
- Flash-Next: 125B total / 6B active + 51B embedding + 4B MTP.
- DeepSeek V4.1-Flash: 552B backbone + 196B Engram; temperature 1.0, top_p 0.95 or 1.0, max_tokens >= 256K (https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash). Too large to hold in 64 GB [unverified whether any engine streams it usably on this Mac].
- Unsloth Qwen4 guide (https://unsloth.ai/docs/models/qwen4): needs llama.cpp with PR 33626; `--spec-type draft-mtp --spec-draft-n-max 2` (~1.3x; depth 3-4 slower); keep PLE on CPU/SSD (`-ot per_layer_token_embd=CPU`).
- Conflict: Unsloth says MTP is inside every GGUF (no `-md`); the local download has a separate MTP file and ggml-org describes a sidecar with depth 3 (https://huggingface.co/ggml-org/Qwen4-35B-A3B-GGUF) [unverified].

## 2. llama.cpp: batching, slots, MTP

- Local `~/models/llama.cpp-master`: HEAD `72a780e` (2026-12-03), shallow (one commit). Has `qwen4exp` arch; inclusion of PR 33626 [unverified].
- Continuous batching is on by default; `-np` default auto; unified KV default only when slots are auto; `--kv-unified-per-slot`, `--cache-ram`, `--ctx-checkpoints` (32 per slot) exist (`tools/server/README.md`).
- MTP with several slots: the current source builds speculation with `n_parallel` and keeps per-sequence MTP state (`tools/server/server-context.cpp` ~line 1534; `common/speculative.cpp` ~line 1925). No `n_parallel=1` restriction found by grep. Not run.
- PR 22673 (merged 2026-05-16): "Parallel decoding with MTP is supported, but not fully optimized yet"; multi-sequence recurrent state cannot be batched efficiently; MTP lowers prefill speed and adds memory. Benchmarks are CUDA only. https://github.com/ggml-org/llama.cpp/pull/22673
- Qwen3.8 and Qwen4 are hybrid or recurrent-style families, so that caveat likely applies [unverified].
- MTP on Metal is mixed:
  - M4 24 GB and M3 Ultra, Qwen3.8, `--parallel 1`: code about +9-10%, prose -12 to -24%, depth 4 clearly negative (https://github.com/sudoingX/qwen38-mtp/blob/master/sweeps/apple-silicon.md).
  - M1 Max, Qwen3.5-9B: net loss; closed "not a bug", maintainer cites Mac speedups elsewhere (https://github.com/ggml-org/llama.cpp/issues/23752).
  - M1 Pro, Qwen3.6-35B: 13x slower under memory pressure; closed without confirmed fix (https://github.com/ggml-org/llama.cpp/issues/23011).
- No M5 Max measurement of llama.cpp with `-np` 2-4, with or without MTP, was found.

## 3. Splash and Strata

**Splash** (https://github.com/incoai/splash): Inco AI's Apple-silicon inference server (Apache-2.0), OpenAI and Anthropic compatible, with DFlash2 speculative decoding and its own Metal kernels.
- Concurrency: `--max-concurrent-requests` 1-8, default 4; `--queue-size` 32, then 503 + Retry-After; `--decode-share` 0.5; automatic batching and prefix reuse; memory may allow fewer lanes (`/status` field `memory_plan.budget.concurrent_requests`). `splash serve --help`; https://github.com/incoai/splash/blob/main/docs/server.md
- Each lane has its own verify block under DFlash2, so speculation and concurrency coexist. Per-lane speedup under load is not published.
- Vendor figures, 4 concurrent short prompts, aggregate vs single stream: Qwen3.6-35B 357 vs 210 tok/s; Qwen3.8-27B 170 vs 74; Flash-Next 171. Hardware M5 Pro; not independently checked (README, docs/performance.md).
- Server flags can override clients: `--reasoning-effort` forces every request. Also useful: `--thinking-token-budget`, `--sampling-default`.
- Models: Qwen4-35B-A3B, Qwen3.8-27B, Qwen3.6-35B, Ornith-1.5-122B, Flash-Next, Flint, Inkling-2-Mini (README). No DeepSeek.
- **Installed 1.7.4 has no Qwen4** (`/opt/homebrew/Cellar/splash/1.7.4/libexec/install/families.py`). 1.7.6 (04 Dec) adds it (https://github.com/incoai/splash/releases). Issue 950 (same day) predates or contradicts this: https://github.com/incoai/splash/issues/950

**Strata** (https://github.com/Niko1221/Strata): open-source local model app and CLI (Windows, Linux, Apple silicon), built to stream large MoE models.
- Models: Flash-Next, Hy4-Flash, Qwen3.6-35B, Ornith-1.5-35B, Inkling-2-Mini (README). Code also has a `deepseek41` path (`~/.local/share/strata/terminal/current/serve/server.py` ~line 3875). Qwen4 and Qwen3.8-27B are not listed.
- Concurrency: `--parallel N`; saved default is one request at a time (same file; `strata serve --help`).
- Mac guide (https://github.com/Niko1221/Strata/blob/main/docs/MAC.md), M5 Max 128 GB, MTP: aggregate 85 tok/s for one to 119-125 for four; per request 96-100 alone, 53-61 at two, 32-40 at four (page's figures are not fully consistent). 0.65 GB per extra sequence at 36,864 context; 32K recommended below 96 GB.
- Local version is 0.2.19; whether the guide (main branch) matches it is [unverified].

## 4. Agent UX to borrow

- Cursor subagents: own context; foreground or background; resume by agent ID; frontmatter `model`, `readonly`, `is_background`; one level of nesting; N agents cost about N times the tokens. Read via a redirect from cursor.com/docs/subagents.md to https://docs.grok.com/build/agents-window/subagents.md [unverified as official]. Original: https://cursor.com/docs/subagents
- Cursor plan mode asks clarifying questions before coding (https://cursor.com/docs/agent/plan-mode); users ask for custom answers beyond the 2-4 options (https://forum.cursor.com/t/allow-custom-user-options-in-plan-mode-follow-up-questions/148395) [unverified].
- Cursor cloud agents accept follow-up instructions to a running agent (https://docs.cursor.com/background-agent/api/add-followup).
- Kiro: requirements/bugfix, design, tasks files; passage comments sent as one batch; dependency graph run in waves (parallel inside a wave); live status on the task list (https://kiro.dev/docs/specs/).
- OpenHands: each sub-task has an ID, is persisted and can be resumed; calls block, parallel via `tool_concurrency_limit` (https://docs.openhands.dev/sdk/guides/task-tool-set.md). Approval inheritance across parallel sub-agents: not found.
- pi (example extension, not core): single, parallel and chain (`{previous}`) modes; 8 tasks max, 4 at once; 50 KB output cap per task; collapsed live view, Ctrl+O to expand; abort is SIGTERM then SIGKILL, keeping partial output; project-defined agents need confirmation (https://github.com/badlogic/pi-mono/blob/main/packages/coding-agent/examples/extensions/subagent/README.md).

## 5. Clarifying questions and decomposition

**Questions**
- No study found comparing multiple-choice with open clarifying questions for coding agents. Treat the format as a UX choice [unverified].
- Ambig-SWE: interaction raises resolve rate up to 74% over non-interactive on underspecified issues. Detecting underspecification varies a lot: Qwen3 Coder sat at chance (never flagged it) and Llama 3.1 70B 48-52%, vs Claude Sonnet 4 up to 89% (https://arxiv.org/html/2502.13069v3).
- A trained 8B asker (CLARITI) matches GPT-5 resolution with 41% fewer questions (https://arxiv.org/abs/2604.14624).
- Classifier-then-question assistant: users preferred its questions (https://arxiv.org/abs/2507.21285).

**Granularity**
- ADaPT (decompose only when the executor fails) beats fixed plan-and-execute: ALFWorld 71.6 vs 43.3, TextCraft 52 vs 27. GPT-3.5 and Llama-2, non-coding tasks (https://arxiv.org/html/2311.05772).
- Runtime-structured decomposition: static fixed splits cost more on retry than one monolithic prompt; retrying only the failed subtask is cheapest. GPT-4, simulated failures, equal success, higher normal-run cost (https://arxiv.org/html/2605.15425).
- EFFGEN (small models) targets 4-7 subtasks (https://arxiv.org/pdf/2602.00887) [unverified, snippet only].
- No granularity sweep for small coding models was found.

## What changes for the design

- Keep "one shared model", but make the worker count a runtime setting (1-4), not a fixed 2. Read the engine's real lane count; handle 503 + Retry-After.
- Do not assume 2 workers means 2x. Published aggregate gains at four requests are about 1.2-2.3x on other hardware (depends on the single-stream baseline), and each stream slows. Benchmark 1/2/3 lanes per engine on this Mac before fixing the default.
- Count the planner as a lane: planner + 2 workers = 3 concurrent requests if the planner stays active.
- Per-model profile: allowed effort values, default, sampling pair (thinking or not), tool parser, MTP/draft settings. Never send a generic effort string.
- Parse tool calls per family (Qwen XML, DeepSeek DSML) or rely on the server's parser, with a malformed-call retry.
- Engine adapter: llama.cpp (`-np`), Splash (`--max-concurrent-requests`), Strata (`--parallel`) differ. Qwen4 needs current llama.cpp or Splash >= 1.7.6.
- MTP: per-model, per-engine toggle, default chosen by measurement.
- Keep each worker's prompt prefix byte-stable (shared system prompt and tools first) for prefix reuse.
- Drop DeepSeek V4.1-Flash as a local 64 GB target unless measured usable.
- Kanban: tasks carry IDs and dependencies, run in waves, are resumable, show collapsed live status, accept follow-ups, and stop gracefully with partial output kept.
- Sub-agents: read-only flag, capped output returned to the planner, no deeper than one level.
- Clarification: run it as an explicit planner step (do not wait for the model to volunteer); few questions, options plus free text.
- Decomposition: start coarse, split further only on failure, retry only the failed task.
