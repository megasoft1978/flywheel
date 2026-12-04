# Planner and task board

Status: design, 2026-12-04. Screens: `design/mockups.html` (v4). Sources: `design/research-notes.md`.
Worker count and role-to-model mapping: pending `bench/engines` results.

## 1. Run model

goal → questions → plan → approve → run → verify → done.

State lives outside the project, in `~/.config/flywheel/runs/<project-hash>/<run-id>/` (hash as for allow rules). Sandboxed commands cannot read or write `~/.config/flywheel`; anything inside the project is model-writable and is never trusted.

| file | content |
|---|---|
| `goal.json` | text, in, out, done criteria, answers |
| `plan.json` | tasks (section 2), rewritten atomically |
| `approval.json` | SHA-256 of what the owner approved |
| `events.jsonl` | append-only: state changes, base SHAs, refs, worker pids, questions, answers, grants, gate results |
| `T<n>/` | brief, transcript, steering, diff, summary |

Task worktrees are `.fw/wt/T<n>` on branch `fw/T<n>`; the run branch is `fw/<plan-slug>`. The parent adds `.fw/` to the repository's `info/exclude`, refuses a linked `.fw` or an existing branch of the same name, and removes a task's worktree and branch after its merge.

Resume replays `events.jsonl` under a per-run lock. A worker still alive (same pid and start time) is stopped first (section 5.3). Only then does a `running` task go back to `queued`; its worktree is kept.

## 2. Plan schema

Enforced with the server's JSON schema support, then validated again in C (servers differ).

Task fields: `id`, `title`, `objective`, `files_owned[]` (1-3), `deps[]`, `acceptance` (shell command), `risk` (low/high).
Plan fields: `provision` (dependency directories, optional setup command), project gate command.
Runtime fields, never written by the model: `state`, `tries`, `review_fixes`, `merge_fixes`, `slot`.

Validation: unique ids, safe as path and branch names; known deps; no cycles; no shared file between tasks that can run together. A bad plan goes back to the planner once with the error, then to the owner.

States: queued ⏳, blocked 🔒, running 🔨, question ❓, failed ❌, review 👀, done ✅, paused ⏸.

## 3. Planner

- Read-only tools only (list, read, search; no `bash`), enforced at dispatch too, plus a repo map with a token budget.
- Drafts goal, In, Out and Done criteria. **Goal confirm**: enter accept, `e` edit in `$EDITOR`, `r` redraft, esc cancel.
- Asking is an explicit step, not left to the model: it must list open ambiguities, which may be empty. At most 4 multiple-choice questions, each with a recommended option and free text; `s` lets the planner decide.
- Emits the plan. Start coarse; split a task only after it fails, and retry only that task.
- **Plan view**: dependency graph by default, 40 columns, same-row tasks can run together, shared files and longest chain named. `g` switches to the list; enter start, `e` edit, `x` drop task, esc keep as draft.
- The owner approves the plan before any worker starts.

### Approval

- Shown in full, never truncated, control characters escaped: every `acceptance` command, the project gate and the setup command.
- The screen says that approval covers the command text only, not the scripts, config or tests it invokes, which workers may change. The sandbox is what contains those. A task owning such a file (`package.json`, `Makefile`, build or test config) is risky.
- `approval.json` hashes tasks, commands and provisioning. The hash is checked before every task start and gate. Any change (edit, split, drop, new gate command) needs approval again.

## 4. Scheduler

- A task starts when its deps are done, its files do not overlap a running task, and a lane is free.
- Lanes: runtime setting 1-4, capped by what the engine serves. The planner takes a lane while it is generating. On HTTP 503, honour `Retry-After`.
- One git worktree per task. Merge in dependency order into the run branch; dependents start from the merged state.
- Merge conflict: the parent starts the merge in the task worktree, the same worker resolves the files, the parent commits. One attempt, then needs-you.
- Subagents do not spawn subagents.

### Provisioning

- A fresh worktree has only tracked files. Before use the parent copies the approved dependency directories into it (APFS clone, never a link to the original), then runs the setup command, if any, sandboxed. Environments with absolute paths (`.venv`) are rebuilt by setup, not copied.
- Setup has no network unless the owner grants it for that exact command.
- Preflight: the project gate runs once on a provisioned base before any worker. If it could not run, nothing starts.

### Git: only the parent moves branches

The current sandbox lets commands in a linked worktree write the repository's shared `objects`, `refs` and `logs` and the worktree's git directory (`writable()` in `tools.c`). So:

- Workers and gates run in a stricter mode: all of those are read-only. No commit, merge, reset or branch change.
- Workers never commit; the parent does, with hooks off (`core.hooksPath=/dev/null`) and no external diff or textconv.
- Before a task the parent records its base SHA and all refs. After the worker and after each gate it checks that the task branch is still at the base, `HEAD` still names it, and other refs changed only by the parent's own actions. Anything else pauses the run and asks the owner; nothing is repaired silently (the owner may have committed).

## 5. Workers

A worker is a child `flywheel` process, one-shot, in the task's worktree (`-C`, `-W`, `-T`, `--transcript`, brief via `-f`, plus `--worker`).

- Why: the agent loop uses global state (`g_cfg`), so processes avoid threading it; the sandbox, gate, loop pruning and compaction are reused.
- Input: the brief (objective, owned files, acceptance, output format, earlier answers) and a repo-map slice. Nothing from other transcripts.
- Output: a summary of at most 300 tokens. The parent computes the diff itself.
- System prompt and tool list are byte-identical across workers so the server can reuse the prefix.
- Workers need the sandbox. The parent never passes `--unsafe` or `--allow-outside-writes`, and refuses to run a plan if started with either or without a sandbox.

### 5.1 Transcript events

Today the transcript is buffered, has no tool names, context size or start events, and `dt` covers prefill too. `--worker` writes one JSON line per event, flushed at once; the parent reads only complete lines.

| event | fields |
|---|---|
| `run_start` | pid, model |
| `turn_start` | turn, time |
| `first_token` | time |
| `turn_end` | completion tokens, prompt tokens (context size), generation seconds from first token, finish |
| `tool_start` | call id, tool name, arguments |
| `tool_end` | call id, exit status, output |
| `question`, `steer_ack` | see below |
| `run_end` | finish |

tok/s = completion tokens / generation seconds. The context limit for the percentage comes from the model profile.

### 5.2 Questions and grants

Plain one-shot mode approves writes and shell commands itself, and answers a network request only with an error. A worker keeps the first and replaces the second:

- It gets an `ask` tool. `question` kinds: `choice` (text, options, recommended), `network` (exact command), `outside_write` (path, reason). A `network: true` call without a grant becomes a `network` question.
- On a question the child writes the event, runs nothing further in that turn, and exits with code 3 (waiting). 0 stays done, anything else not done.
- The parent frees the lane, asks the owner, and starts the worker again with the answer added to the brief. Waiting uses no retry. A restarted worker is told its edits exist, so it is not nudged to write from scratch.
- A network grant is for one exact command, once; it is recorded in run state and passed in a file the sandbox cannot reach. Never inferred, never "always".
- Outside writes are not grantable: the owner does it by hand or refuses.

### 5.3 Steering and stopping

- `@T2 text` appends to `T2/steer.jsonl`. The child (`--steer FILE`) reads new lines between turns, adds them as user messages and emits `steer_ack`. Unacknowledged lines go into the next brief.
- Stop with **SIGINT**: it aborts the request and kills the running command. SIGTERM can kill the child and leave its command alive in its own process group. After a grace period the parent kills the child and every remaining process of its commands.
- The parent forwards this on quit, esc, `x` and its own fatal signals (the TUI's current SIGKILL of child groups is not enough for workers). A child that loses its parent stops itself.
- Background processes must not outlive a task: the process sweep, today for network commands only, also applies to workers and gates.

## 6. Verification

1. **Snapshot first**, before any gate can create files. With a temporary index the parent builds a tree of the whole worktree against the base SHA: commits, staged, unstaged, untracked (not ignored) and both sides of renames. A commit made by a worker fails the ref check. After a conflict fix the base is the merged run-branch tip.
2. Owned-file check on that diff: any other path fails the task. Diff size and review use the same snapshot.
3. Gates run in a clean provisioned checkout of the snapshot (not the worker's worktree): task `acceptance`, then the project gate. Run by the parent, sandboxed, no network, after the same deny check as model commands. No sandbox: refuse.
4. Gate result is pass, fail or **could not run**. Only exit 0 passes. Could not run (sandbox setup failed, exit 126/127, missing tool or dependency, `npx` without TypeScript) blocks the task as needs-you and uses no retry. A timeout is a fail. Today `profile.c` counts 126/127 and some tool errors as not failed; the planner path must not.
5. The parent commits exactly the snapshot that passed.
6. Retry with the gate error text, at most 2 times. An identical failed tool call is cut by the existing loop pruning.
7. Risky = planner marked it high, or it was retried, or the diff is large (default >150 changed lines), or it owns a script, config or test file the approved commands rely on (section 3, Approval). Risky tasks get a second-model review; a diff comment becomes steering for the worker (a restart if it has exited).
8. After the reviewer passes a risky task, **the owner approves** (y/n). Small gate-passing diffs are approved automatically.
9. Review fixes: own limit of 1. Merge fixes: own limit of 1. Neither uses the 2 gate retries. Past a limit: needs-you.
10. Finish: full suite on a clean checkout of the run branch, then each Done criterion checked with evidence. A criterion with no evidence is shown as unchecked, never ticked.

## 7. UI (`tui.c`)

- Strip: one dot per task, plus `lanes · tok/s`. Chat stays usable.
- More than about 12 tasks at 40 columns: finished tasks fold into `✅×N`.
- Engine states in the meter: all lanes busy; lane idle, with the reason; swapping model, with elapsed time; engine down, with retry countdown.
- Needs-you: second strip line and terminal bell.
- On empty input: `a` answers or decides, `r` reviews, `space` opens the light list. `ctrl-b` opens the full board.
- Review: `y` approve, `c` comment a line, `n` reject with a note, `d` full diff, esc later.
- **Task detail** (`enter` on a task): state, try, lane, context, worktree, owned files, transcript tail. `←→` previous or next, `↑↓` scroll, `d` diff so far, `x` stop task, `@T` hint.
- **Stuck** (2 retries used), `a` offers: retry with my hint; planner splits the task (new approval); I fix it myself (shows its worktree, then snapshot and gates as usual); skip (dependents stay blocked). `l` shows the logs. Retry with hint and splitting are the owner's explicit choice, not automatic retries.
- **Resume screen**: resume, look at the board, not now, drop the plan (asks again).
- Only the parent asks the owner; each question names its task.
- Quit with tasks running: children are stopped (5.3), partial output kept, run resumable.

### After done

Nothing below happens without its key press. The scheduler never touches the owner's branch and never pushes.

- `m` merge the run branch into the branch the plan started from. Refused on a dirty tree; a conflict aborts the merge and says so.
- `p` open PR: after a confirmation naming remote and branch, push the run branch and open the PR.
- `d` full diff.
- `u` undo all, after confirmation: before `m`, drop the run branch and worktrees; after `m`, add a revert commit. No reset, no force push; an opened PR is left to the owner.

## 8. Models and providers

Roles: planner, worker, reviewer. Each maps to endpoint, model and a model profile:

| profile field | why |
|---|---|
| allowed reasoning efforts and default | Qwen4 and Qwen3.8 differ; templates reject unknown values |
| sampling, thinking and non-thinking | from the model card |
| context limit | shown in task detail |
| tool-call parsing | differs by model family and engine |
| speculative decoding on/off | measured per engine |

`/models` screen: role, model, engine; worker slots; retries (shown, 2); `↑↓` pick, enter change, `t` test the engine, esc save. Stored in `~/.config/flywheel`.

One shared model is the default on 64 GB. Paid subscriptions are later: they only need another provider behind the same role table.

## 9. Build slices

Each ends with `make test-unit test-http` plus its own tests, and a review. New sources also go in `Makefile`; shared types in `src/flywheel.h`. CLI flags are parsed in `src/main.c` (`args.c` only parses tool-call JSON).

| # | slice | files | covers |
|---|---|---|---|
| 1 | plan schema, validation, run state, approval hash, events, resume replay | `src/plan.c` (new), tests | 1, 2, 3 Approval |
| 2 | model profiles, role table, request fields per profile | `src/models.c` (new), `src/http.c`, `src/main.c` | 8 |
| 3 | planner: read-only tools, questions, schema plan call | `src/planner.c` (new), `src/http.c`, `src/tools.c`, `src/agent.c` | 3 |
| 4 | worker: events, `ask`, grants, steering, stop, git-read-only sandbox, process sweep | `src/worker.c` (new), `src/main.c`, `src/agent.c`, `src/http.c`, `src/tools.c` | 5, 4 Git |
| 5 | one-lane scheduler, worktrees, provisioning, snapshot, gates, commit, merge (no UI) | `src/sched.c` (new), `src/profile.c` | 4, 6.1-6.6 |
| 6 | several lanes, 503 and `Retry-After`, engine states | `src/sched.c`, `src/http.c`, `src/minihttp.c` | 4, 7 meter |
| 7 | goal confirm, plan graph and list, strip, light list, question dialog | `src/tui.c` | 3, 7 |
| 8 | review flow, stuck choices, final checklist, merge, PR, undo | `src/sched.c`, `src/tui.c` | 6.7-6.10, 7 |
| 9 | board, task detail actions, `@T`, resume screen, models screen | `src/tui.c`, `src/models.c` | 7, 8 |

## Open

- Lane default and planner/worker models: after the benchmark.
- Large-diff threshold: 150 lines is a first guess.
- Provisioning cost and which directories to propose per stack; check that tools work under the sandbox in a cloned dependency tree.
- Shared git objects and refs stay writable to ordinary chat commands in a repository; only workers and gates get the stricter mode.
