# Internal Flywheel stack selection

The matrix compares verified passes per agent-active minute under a 120-turn,
900-second wall ceiling. Harbor can impose a lower ceiling, leaving 60 seconds
for the agent to exit and collect logs before its hard timeout. These results
are **internal and capped**. See [PROTOCOL.md](PROTOCOL.md) for full-suite runs.

## Prepare

Use a clean worktree at `583a079` for H0 and branch `harness/matrix-h1` for H1.
Run `make test-unit test-http` in both source trees. On H1, run
`python3 tests/test_cutoff_replay.py` with the native build. The original
`circuit-fibsqrt` cutoff occurred at turn 141 after about 2,436 seconds. The
replay exercises that response shape within the matrix budget.

Copy `bench-tb/matrix.example.json` into a local job directory and fill the
paths and H1 commit. On freeze, the controller builds separate static Linux
binaries from each clean source and downloads the exact Harbor dataset by
digest. Record any extra exposure in `exposed`, with a path or reason per
task. The controller also scans historical Harbor results and includes the
known accidental exposure in selection.
Keep raw confirmation assignments and logs out of selection auditor inputs.

The example uses pi4 with H0 and H1, then a pinned TensorFold 4-bit conversion
of the standard Qwen weights on the selected harness. This is a stack
comparison. The artifacts come from different conversions.
Use Inkling or looped Qwen only when an audit identifies a reason to
retest, and record the reason in `admission_evidence` in the backend.
Looped Qwen additionally requires its pinned engine and `loop_adapter`;
the controller uses two loop passes and LoopCD 0.25. Both optional research
arms remain paused in the default manifest.

## Run

From the repository root, with Python 3.11+ and Harbor available:

```sh
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run freeze /absolute/path/to/matrix.json
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run dry-run
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run run --through P0
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run run --through B
```

Keep other inference and build jobs idle during timing. The controller owns
the shared Harbor lock and its own engine. It starts the frozen engine, checks
the reported model, warms it before each batch, and stops it on exit. Each
batch uses the same ordered task IDs and one active worker. Each attempt gets
a unique job directory. A stopped run can resume with the same command.
The controller reconciles finished attempts and keeps any incomplete attempt
in its original job directory. Unresolved result provenance or infrastructure
stops the run. Host-proven outages permit one replacement per attempt,
with at most six replacements total. Ordinary verifier failures and cap
hits stay in the results.

The controller screens eight tasks in two groups of four, with a maximum of
48 scored screening runs. It advances a maximum of two backends alongside an
eligible H1 and the incumbent to twelve more selection tasks. Backend
screening uses the matching pi4 harness as control. Final stack comparisons
use H0 with pi4. A qualifying finalist produces the owner checkpoint.
Only after the owner authorizes the exact frozen matrix and finalist, run:

```sh
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run approve MATRIX_ID FINALIST
python3 bench-tb/matrix_tb21.py bench-tb/jobs/matrix-run run --through R
```

Confirmation uses the clean partition and repeats ten tasks with reversed
finalist order. See `matrix_policy.py` for the stop and promotion rules.
The held-out ceiling of 240 counts all launched attempts. A zero-pass
control has no defined relative throughput ratio. The screen permits a
challenger with at least two passes to advance in that case. Later gates
require a defined relative improvement.

Read `report.md` and `results.json` in the matrix directory. Preserve
`freeze.json`, `state.json`, engine logs, and the referenced Harbor trial
directories together. Use a new workspace for changes to a frozen setting.
Command Code build and audit sessions, when available, should pin
`deepseek/deepseek-v4.1-flash` and stay outside task containers. Save their
session provenance with the run and keep them idle during timed inference.
