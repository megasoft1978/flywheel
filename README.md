# flywheel

**A terminal coding agent in C for a model running on your Mac: no cloud account, no API key.**

![flywheel fixing a Python bug in the terminal, with approval dialogs](docs/demo.gif)

15 s excerpt of one real run at original speed (approvals answered by the recording script), from an
earlier build: [full 56 s video](https://megasoft1978.github.io/flywheel/) · [transcript](demo/transcript.jsonl).

[Website](https://megasoft1978.github.io/flywheel/) · [Safety](#safety) · [Limits](#limits) · [Results](#results) · MIT

## How it works

![The local model sends a tool call, flywheel repairs or rejects it, commands run in the sandbox on macOS, output goes back to the model with a loop breaker watching for repeats, and a check gate runs when it has finished in TypeScript, Python, Go and Rust projects](docs/how-it-works.svg)

File edits do not run in the sandbox; the file tools are confined to the project. Only TypeScript,
Python, Go and Rust projects (the last two experimental) get a check gate; others finish without one.
It is a type check or compile, also run now and then on long runs: passing does not mean correct.

## Why use it

- **Local, no API key.** The model runs on your Mac. flywheel is about 11k lines of C (plus vendored
  cJSON), and the macOS build links only `libcurl`.
- **Sandboxed on macOS.** Commands the model runs cannot write outside the project and a private temp
  directory, or reach the network unless you approve it. [Limits apply](#safety).
- **Built for a local model's mistakes.** A loop breaker prunes repeated turns. Tool-call repair
  recovers shell commands from JSON with raw control characters and never runs truncated ones.

## Quickstart

macOS on Apple Silicon, with `clang` and `libcurl`. `setup` needs Homebrew and `aria2c`
(`brew install aria2`); the model and drafter need about 19 GB of disk.

```bash
git clone https://github.com/megasoft1978/flywheel
cd flywheel
make
./flywheel setup     # installs the engine and downloads the model, asking first
./flywheel           # interactive session
```

Tested with Qwen3.8-27B served by Splash with a DFlash2 drafter on an M5 Max, 64 GB
([details](docs/advanced.md#tested-stack-and-servers)). Smaller Macs, other engines and other models
are untested.

## Usage

`make install` copies the binary to `~/.local/bin`.

```bash
flywheel                      # interactive session
flywheel "fix the bug"        # one-shot: approves commands automatically
flywheel -f task.md           # one-shot too, as is piped input
flywheel setup                # engine + model
```

Options: `-C DIR` working directory, `-m MODEL`, `-e URL` endpoint, `--unsafe`, `--version`,
`--help` (`--help all` lists more). `--max-tokens N` (or `FW_MAX_TOKENS`) sets the most tokens the model
may write in one reply; the default is 12000. Images: drag a file in, type its path (`./shot.png`, not a bare
name) or URL, or paste the clipboard's with `^V` or `/paste`; click one to preview it
([details](docs/advanced.md#images)).

### Plans

In an interactive session, `/plan <what you want done>` splits a task into several. You confirm the
goal, answer the planner's questions and read the plan (`g` list or graph, `e` edit, `x` drop a
task, `esc` keep the draft). `enter` shows every command the plan will run; nothing starts before you
approve them. Approval covers that command text, not the scripts or tests it invokes. A plan needs
the sandbox (macOS) and never runs under `--unsafe`. Tasks run on their own branch; your checkout is
not touched until you say so.

While it runs, a strip at the bottom shows one icon per task and you can keep chatting. `space` (empty
input) lists the tasks, `a` answers a worker's question, `@T2 text` sends a message to task T2, `esc`
stops, `/lanes 1-4` sets how many tasks run at once.

A risky task (the planner says so, it needed a retry or a review fix, its diff is large, or it owns a
script, config or test file) gets a second review by the `reviewer` role and then waits for you: `r`
opens it (approve, comment a line, reject, full diff). Review comments go back to the task's worker
once. A task that used its retries waits for `a`: retry with a hint, have the planner split it (new
approval), fix it yourself in its worktree, or skip it.

A merged task's worktree is removed. One that holds files nobody provisioned (build outputs, your own)
moves to `.fw/kept/<run>-<task>`, detached, and its `fw/<task>` branch goes, so the next plan can use
that name.

When every task has merged into the run branch, the full suite runs on a clean checkout of it and
each Done criterion is ticked only with evidence from that output. Then, only on your key press, with
a confirmation: `m` merges into the branch you started on (refused on a tree that is not clean), `p`
pushes the run branch and opens a pull request with `gh`, `d` shows the whole diff, `u` undoes
(before a merge: run branch and worktrees removed; after: a revert commit; never a reset or a force
push). `esc` puts the keys away, `/plan` brings them back. Nothing is ever pushed on its own.

`ctrl-b` opens the full board (columns for queued, running, needs you, review and done; one stacked
list under 60 columns). Arrow keys move, `enter` opens a task: state, try, slot, context use against the
model's limit, worktree, owned files and the transcript tail. There `←→` go to the previous or next
task, `↑↓` scroll, `d` shows its diff so far, `x` stops it (asks first; its edits stay in its worktree
and no retry is used) and `c` resumes it. With an empty input, `←→` pick a dot of the strip and `enter`
opens it. When you start flywheel or type `/plan` and an unfinished plan exists, it is offered:
resume it (workers still alive are stopped first, finished work is kept), look at the board, not now, or
drop it (asks again). `/models` shows the planner, worker and reviewer roles with their model and
engine, the worker lanes and the retries (2 per task); `enter` changes one, `t` tests that engine, `esc`
saves to `~/.config/flywheel/models.json`.

## Safety

> [!WARNING]
> flywheel runs shell commands and project code on your machine.
>
> - **No sandbox on Linux.** There, approved commands can write anywhere you can and use the network.
> - **A project `.env` is readable by the model**, as are other secrets in the places it may read.
> - **One-shot approves commands automatically**: a prompt argument, `-f` or piped input. So does
>   `bench`. Network access is excepted.
> - **"Always allow" is remembered.** The interactive UI does not ask again for such a command, even
>   if the model has since changed the files it runs.
> - **Use a VM for untrusted repositories and tasks.**

On macOS, the commands the model runs and the verification gate go through a Seatbelt sandbox. Files
inside the project can still change, including build scripts you may later run outside it.
Everything you can read outside your home directory stays readable and can reach the model.
Start flywheel in a project directory, not in your home directory. `--unsafe` turns off the sandbox
(on macOS too) and environment filtering; where there is no sandbox, one-shot and `bench` refuse to
run without it.

`--allow-localhost` (command line only, off by default) lets sandboxed commands connect to services
on this machine (`127.0.0.1`, `::1` and its own addresses), such as a running database. Commands
cannot listen, so a test that starts its own server fails. It grants no other host and no unix socket
(Docker, ssh-agent). It applies to every sandboxed command, plans' workers and gates included, so any
service listening on the machine, the model server too, is then open to them. macOS only: where there
is no sandbox there is nothing to open.
[Full safety page](docs/safety.md): every rule, exception and known gap.

## Limits

- No API key support, so hosted services that require one will not work.
- The Linux build has no HTTPS and no sandbox.
- No context compaction.
- Images only from typed or pasted input; no audio or video.
- Go and Rust checks are experimental.
- Detached background processes are found and killed only for sandboxed commands that had the
  network, and for `bench` grading scripts.

## Results

No scored benchmark or same-model comparison yet; Terminal-Bench 2.1 is being prepared ([protocol](bench/PROTOCOL.md)).
Early single runs and their caveats are in [benchmarks](docs/benchmarks.md): on a private suite that
flywheel was tuned on, Claude models scored clearly higher, under a different protocol.

## Docs

[Safety](docs/safety.md) · [Advanced](docs/advanced.md) (flags, config, images, harness, development) ·
[Benchmarks](docs/benchmarks.md)

## License

[MIT](LICENSE)
