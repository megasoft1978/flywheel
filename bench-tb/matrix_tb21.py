#!/usr/bin/env python3
"""Run the capped Flywheel-only matrix described in bench/MATRIX.md."""

import argparse
from contextlib import contextmanager
import hashlib
import math
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from urllib.request import Request, urlopen

from harvest_tb21 import classify, load_outages, outage_overlap, parse_iso
from matrix_policy import (
    confirm_promotes, paired, rank_finalist, screen_promotes, screen_stop,
    selection_eligible,
)

HERE = Path(__file__).resolve().parent
DATASET = "terminal-bench/terminal-bench-2-1"
JOBS = HERE / "jobs" / "tb21"
LEASE = JOBS.parent / "tb21.lock"
DEV_TASKS = ("fix-git",)
EXPOSED = "break-filter-js-from-html"
H0, H1 = "pi-h0", "pi-h1"
ARCHES = ("arm64", "amd64")
HELD_LIMIT, OUTAGE_LIMIT = 240, 6
SOURCE_FILES = (
    "matrix_tb21.py", "matrix_policy.py", "run-tb21.sh", "flywheel_agent.py", "build-zig.sh",
    "tb21_state.py", "harvest_tb21.py", "tb21-tasks.txt", "tb21-dev-tasks.txt",
    "tb21-timeouts.tsv",
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text())


def encoded(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def write(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(encoded(value))
    temporary.replace(path)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(path):
    require(path.is_dir() and not any(p.name.endswith(".incomplete") or
            (p.is_symlink() and not p.exists()) for p in path.rglob("*")),
            f"invalid model snapshot: {path}")
    files = {str(f.relative_to(path)): digest(f) for f in sorted(path.rglob("*"))
             if f.is_file()}
    require("config.json" in files and any(f.endswith(".safetensors") for f in files),
            f"incomplete model snapshot: {path}")
    return files


def names(filename):
    return [s.split("/")[-1] for s in (HERE / filename).read_text().splitlines()
            if s.strip() and not s.startswith("#")]


def dataset_snapshot(directory):
    sources = sorted(directory.glob("*/task.toml"))
    tasks = names("tb21-tasks.txt")
    require(len(tasks) == len(set(tasks)) == len(sources) == 89
            and {p.parent.name for p in sources} == set(tasks),
            "dataset export differs from the pinned task list")
    timeouts = {}
    for line in (HERE / "tb21-timeouts.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            task, agent, verifier = line.split("\t")
            timeouts[task] = (float(agent), float(verifier))
    checks = {}
    for path in sources:
        task = path.parent.name
        doc = tomllib.loads(path.read_text())
        require((doc["agent"]["timeout_sec"], doc["verifier"]["timeout_sec"])
                == timeouts.get(task), f"timeout mismatch: {task}")
        checks[task] = {"agent": timeouts[task][0], "family": str(doc.get("metadata", {}).get(
            "category", "unknown")), "toml_sha256": digest(path)}
    return checks


def partitions(tasks, dev, ledger):
    require(len(dev) == 10 and len(set(dev)) == 10 and set(dev) <= tasks.keys(),
            "expected ten existing dev tasks")
    require(EXPOSED in tasks and EXPOSED not in dev and EXPOSED in ledger,
            "known held-out exposure must be in the ledger")

    def order(pool):
        groups = {}
        for task in pool:
            facts = tasks[task]
            timeout = facts["agent"]
            bucket = 0 if timeout <= 900 else 1 if timeout <= 3600 else 2
            groups.setdefault((facts["family"], bucket), []).append(task)

        def key(task):
            return hashlib.sha256(f"20261130:{task}".encode()).digest()

        queues = [sorted(group, key=key) for _, group in sorted(groups.items())]
        return [q[i] for i in range(max(map(len, queues), default=0))
                for q in queues if i < len(q)]

    candidates = set(tasks) - set(dev) - ledger.keys()
    held = order(candidates)
    require(len(held) >= 29, "too few clean tasks for selection and stability panel")
    clean = held[19:]
    return {"D": dev, "A": [EXPOSED] + held[:7], "B": held[7:19],
            "C": clean, "R": order(clean)[:10]}


def historical_ledger(explicit, tasks):
    ledger = {EXPOSED: ["STATUS.md FW-ONEGLOB"]}
    for task, evidence in explicit.items():
        require(task in tasks and isinstance(evidence, str) and evidence.strip(),
                f"invalid ledger entry: {task}")
        ledger.setdefault(task, []).append(evidence)
    for root in (JOBS.parent, HERE.parent / ".worktrees" / "qwen27" / "bench-tb" / "jobs",
                 HERE.parent / ".worktrees" / "auto" / ".auto" / "trials"):
        for path in root.rglob("result.json"):
            value = read(path)
            task = value.get("task_name")
            if isinstance(task, str) and task.split("/")[-1] in tasks:
                ledger.setdefault(task.split("/")[-1], []).append(str(path))
    return {task: sorted(set(evidence)) for task, evidence in sorted(ledger.items())}


def sources_for(cell):
    dist = Path(cell["dist_dir"])
    return {arch: digest(dist / f"flywheel-linux-{arch}") for arch in ARCHES}


def verify_source(cell):
    source = Path(cell["source"])
    commit = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    require(commit == cell["commit"], f"source commit changed: {source}")
    status = subprocess.check_output(
        ["git", "-C", source, "status", "--porcelain", "--", "src", "third_party", "Makefile"],
        text=True,
    )
    require(not status, f"dirty harness source: {source}")


def version(binary):
    return subprocess.check_output([binary, "--version"], text=True, timeout=20).strip()


def prepare_configuration(workspace, cfg, staging):
    engine = str(Path(cfg["engine"]).resolve(strict=True))
    control = cfg["backends"]["pi"]
    require(set(cfg["backends"]) <= {"pi", "official", "inkling", "looped"},
            "unsupported backend")
    require(control["draft_dir"], "incumbent drafter missing")
    cells = {}
    for harness in ("h0", "h1"):
        values = cfg["harnesses"][harness]
        base = {"source": str(Path(values["source"]).resolve(strict=True))}
        base["commit"] = subprocess.check_output(
            ["git", "-C", base["source"], "rev-parse", "--verify", values["commit"] + "^{commit}"],
            text=True,
        ).strip()
        if harness == "h0":
            require(base["commit"].startswith("583a079"), "H0 must be frozen main at 583a079")
        verify_source(base)
        build = staging / "binaries" / harness
        subprocess.run(["bash", str(HERE / "build-zig.sh")], check=True,
                       env=dict(os.environ, SOURCE_DIR=base["source"], DIST_DIR=str(build)))
        verify_source(base)
        base["dist_dir"] = str(build)
        base["binaries"] = sources_for(base)
        base["dist_dir"] = str(workspace / "binaries" / harness)
        for backend, facts in cfg["backends"].items():
            if backend in ("inkling", "looped"):
                require(facts.get("admission_evidence"), f"{backend} is paused without an audit")
            cells[f"{backend}-{harness}"] = dict(base, backend=backend)

    backends = {}
    for name, values in cfg["backends"].items():
        model = values["model"]
        require(isinstance(model, str) and model and not any(c.isspace() for c in model),
                f"invalid served model ID: {name}")
        binary = str(Path(values.get("engine", engine)).resolve(strict=True))
        model_dir = Path(os.path.abspath(os.path.expanduser(values["model_dir"])))
        draft = values.get("draft_dir")
        draft_dir = Path(os.path.abspath(os.path.expanduser(draft))) if draft else None
        require(name != "official" or re.fullmatch(r"[a-f0-9]{40}", model_dir.name),
                "official Qwen must be pinned by immutable snapshot revision")
        require(name != "looped" or values.get("engine"), "looped Qwen requires its pinned engine")
        require(name != "looped" or values.get("loop_adapter"),
                "looped Qwen needs its audited adapter")
        require(name == "looped" or not values.get("loop_adapter"), "loop adapter outside looped cell")
        loop_adapter = (str(Path(values["loop_adapter"]).expanduser().resolve(strict=True))
                        if name == "looped" else None)
        port = cfg["port"]
        require(type(port) is int and 1024 <= port <= 65535, "invalid engine port")
        args = [binary, "serve", "--model-dir", str(model_dir)]
        if draft_dir:
            args += ["--draft-model", str(draft_dir)]
        args += ["--model", model, "--port", str(port), "--allowed-host=host.docker.internal",
                 "--no-webui", "--thinking-token-budget=1024", "--max-concurrent-requests=1",
                 "--idle-release=off", "--offline"]
        if loop_adapter:
            args += ["--loop-passes", "2", "--loop-adapter", loop_adapter, "--loop-cd", "0.25"]
        backends[name] = {
            "argv": args, "engine_sha256": digest(Path(binary)), "engine_version": version(binary),
            "model": model,
            "loop_adapter": loop_adapter,
            "loop_adapter_sha256": digest(Path(loop_adapter)) if loop_adapter else None,
            "model_dir": str(model_dir), "model_files": artifact(model_dir),
            "draft_dir": str(draft_dir) if draft_dir else None,
            "draft_files": artifact(draft_dir) if draft_dir else None,
            "host_endpoint": f"http://127.0.0.1:{port}/v1",
            "engine_url": f"http://host.docker.internal:{port}/v1",
            "admission_evidence": values.get("admission_evidence"),
        }
    if "official" in backends:
        def weight_hashes(files):
            return sorted(value for name, value in files.items() if name.endswith(".safetensors"))
        require(weight_hashes(backends["pi"]["model_files"])
                != weight_hashes(backends["official"]["model_files"]),
                "official Qwen and the incumbent have identical weights")

    dataset_digest = next(line.split()[-1] for line in (HERE / "tb21-tasks.txt").read_text().splitlines()
                          if line.startswith("# dataset-digest:"))
    download = staging / "dataset"
    subprocess.run(["harbor", "download", f"{DATASET}@{dataset_digest}",
                    "--output-dir", str(download)], check=True)
    tasks = dataset_snapshot(download / DATASET.split("/")[-1])
    ledger = historical_ledger(cfg.get("exposed", {}), tasks)
    manifest = {
        "dataset": DATASET,
        "dataset_digest": dataset_digest,
        "cells": cells, "backends": backends, "tasks": tasks,
        "partitions": partitions(tasks, names("tb21-dev-tasks.txt"), ledger),
        "contamination": ledger, "seed": 20261130,
        "caps": {"wall": 900, "turns": 120, "held_out": HELD_LIMIT, "outage": OUTAGE_LIMIT},
        "source_hashes": {name: digest(HERE / name) for name in SOURCE_FILES},
        "harbor_version": version("harbor"),
        "zig_version": subprocess.check_output(["zig", "version"], text=True).strip(),
        "host": {"os": os.uname().sysname, "arch": os.uname().machine},
    }
    return manifest


def freeze(workspace, spec):
    require(not workspace.exists(), f"matrix workspace exists: {workspace}")
    workspace.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".matrix-prep-", dir=workspace.parent) as directory:
        staging = Path(directory)
        manifest = prepare_configuration(workspace, read(spec), staging)
        workspace.mkdir(mode=0o700)
        shutil.move(staging / "binaries", workspace / "binaries")
    manifest["matrix_id"] = hashlib.sha256(encoded(manifest).encode()).hexdigest()
    write(workspace / "freeze.json", manifest)
    (workspace / "freeze.json").chmod(0o444)
    write(workspace / "state.json", {"matrix_id": manifest["matrix_id"], "trials": {}})
    return manifest


def check_frozen(manifest):
    expected = manifest["matrix_id"]
    unsigned = {k: v for k, v in manifest.items() if k != "matrix_id"}
    require(hashlib.sha256(encoded(unsigned).encode()).hexdigest() == expected,
            "frozen manifest changed")
    for name, sha in manifest["source_hashes"].items():
        require(digest(HERE / name) == sha, f"matrix file changed: {name}; freeze a new matrix")
    require(version("harbor") == manifest["harbor_version"], "Harbor version changed")
    require(manifest["host"] == {"os": os.uname().sysname, "arch": os.uname().machine},
            "matrix host platform changed")


def context(manifest, cell):
    return manifest["cells"][cell], manifest["backends"][manifest["cells"][cell]["backend"]]


def check_cell(manifest, cell, verify_artifacts=True):
    harness, backend = context(manifest, cell)
    verify_source(harness)
    require(sources_for(harness) == harness["binaries"], f"{cell}: Linux binaries changed")
    require(digest(Path(backend["argv"][0])) == backend["engine_sha256"], f"{cell}: engine changed")
    require(version(backend["argv"][0]) == backend["engine_version"], f"{cell}: engine version changed")
    if backend["loop_adapter"]:
        require(digest(Path(backend["loop_adapter"])) == backend["loop_adapter_sha256"],
                f"{cell}: loop adapter changed")
    if verify_artifacts:
        require(artifact(Path(backend["model_dir"])) == backend["model_files"],
                f"{cell}: model snapshot changed")
        if backend["draft_dir"]:
            require(artifact(Path(backend["draft_dir"])) == backend["draft_files"],
                    f"{cell}: drafter snapshot changed")


def trial_key(cell, stage, task, attempt):
    return f"{stage}/{cell}/{task}/{attempt}"


def task_rows(state, cell, stage, tasks, attempt=1):
    return {task: state["trials"].get(trial_key(cell, stage, task, attempt), {}).get("row")
            for task in tasks}


def pairs(state, control, cell, stage, tasks, attempt=1):
    return paired(task_rows(state, control, stage, tasks, attempt),
                  task_rows(state, cell, stage, tasks, attempt))


def batch(cell, stage, tasks, attempt=1):
    return dict(cell=cell, stage=stage, tasks=tasks, attempt=attempt)


def schedule(manifest, state):
    cells, split = manifest["cells"], manifest["partitions"]
    a, b = split["A"], split["B"]
    details = {"screen": {}, "selection": {}}

    def next_batch(cell, stage, tasks, attempt=1):
        pending = [t for t, row in task_rows(state, cell, stage, tasks, attempt).items()
                   if row is None]
        return batch(cell, stage, pending, attempt) if pending else None

    def ready(cell):
        nonlocal job
        job = next_batch(cell, "P0", DEV_TASKS)
        if job:
            return False
        return all(row["status"] == "pass" and (row.get("telemetry") or {}).get("calls", 0) > 0
                   for row in task_rows(state, cell, "P0", DEV_TASKS).values())

    def screen(control, cell):
        nonlocal job
        job = (next_batch(control, "A", a[:4])
               or next_batch(cell, "A", a[:4]))
        if job:
            return False
        stats = pairs(state, control, cell, "A", a[:4])
        stop = screen_stop(stats, cells[cell]["backend"])
        if stop:
            details["screen"][cell] = {"stop": stop, **stats}
            return False
        job = next_batch(control, "A", a) or next_batch(cell, "A", a)
        if job:
            return False
        stats = pairs(state, control, cell, "A", a)
        promotes = screen_promotes(stats)
        details["screen"][cell] = {"promotes": promotes, **stats}
        return promotes

    job = None
    for cell in (H0, H1):
        ok = ready(cell)
        if job:
            return job, details
        if not ok:
            if cell == H0:
                return None, {**details, "decision": "blocked: incumbent smoke failed"}
            details["h1_gate"] = "failed smoke"
    harness = 0
    p2 = []
    if "h1_gate" not in details:
        wins = screen(H0, H1)
        if job:
            return job, details
        if wins:
            harness = 1
            p2.append(H1)
    for backend in sorted(manifest["backends"].keys() - {"pi"}):
        cell = f"{backend}-h{harness}"
        if not ready(cell):
            if job:
                return job, details
            details["screen"][cell] = {"stop": "failed smoke"}
            continue
        wins = screen(f"pi-h{harness}", cell)
        if job:
            return job, details
        if wins:
            p2.append(cell)
    ranked_backends = sorted((c for c in p2 if c != H1),
                             key=lambda c: (-details["screen"][c]["candidate_qpm"], c))
    p2 = ([H1] if H1 in p2 else []) + ranked_backends[:2]
    if not p2:
        return None, {**details, "decision": "keep incumbent"}
    for cell in [H0] + p2:
        job = next_batch(cell, "A", a) or next_batch(cell, "B", b)
        if job:
            return job, details

    def joined(cell, phases):
        return {f"{stage}/{attempt}/{task}": row
                for stage, tasks, attempt in phases
                for task, row in task_rows(state, cell, stage, tasks, attempt).items()}

    def comparison(cell, phases):
        return paired(joined(H0, phases), joined(cell, phases))

    eligible = {}
    for cell in p2:
        stats = comparison(cell, [("A", a, 1), ("B", b, 1)])
        details["selection"][cell] = stats
        if selection_eligible(stats):
            eligible[cell] = {**stats, "preference": 0 if cell == H1 else 1}
    finalist = rank_finalist(eligible)
    if not finalist:
        return None, {**details, "decision": "keep incumbent"}
    details["finalist"] = finalist
    approval = state.get("approval")
    if approval != {"matrix_id": manifest["matrix_id"], "finalist": finalist}:
        return None, {**details, "decision": "waiting for owner approval"}
    for cell, tasks, stage, attempt in (
        (H0, split["C"], "C", 1), (finalist, split["C"], "C", 1),
        (finalist, split["R"], "R", 2), (H0, split["R"], "R", 2),
    ):
        job = next_batch(cell, stage, tasks, attempt)
        if job:
            return job, details
    confirm = comparison(finalist, [("C", split["C"], 1)])
    repeat = comparison(finalist, [("C", split["R"], 1), ("R", split["R"], 2)])
    selected = confirm_promotes(details["selection"][finalist], confirm, repeat)
    return None, {**details, "confirm": confirm, "repeat": repeat,
                  "decision": finalist if selected else "keep incumbent"}


def seconds(start, finish):
    a, b = parse_iso(start), parse_iso(finish)
    require(a is not None and b is not None and b > a, "invalid Harbor timestamps")
    return (b - a).total_seconds()


def telemetry(path):
    if not path.is_file():
        return None
    totals = dict(tokens=None, cached=None, reasoning=None, prefill_ms=None, decode_ms=None)
    turns = calls = cutoffs = 0
    finish = None
    for line in path.read_text().splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            return None
        if not isinstance(event, dict):
            return None
        if "run_finish" in event:
            finish = event["run_finish"]
        if "turn" in event:
            turns += 1
            calls += len(event.get("calls", []))
            cutoffs += event.get("finish") == "length"
            for key, total in totals.items():
                value = event.get(key)
                if type(value) in (int, float) and math.isfinite(value) and value >= 0:
                    totals[key] = (0 if total is None else total) + value
    return dict(totals, turns=turns, calls=calls, cutoffs=cutoffs, finish=finish)


def collect(manifest, job_dir, binding, binding_path):
    results = list(job_dir.glob("*/result.json"))
    require(len(results) <= 1, f"duplicate Harbor trials: {job_dir}")
    outages, problems = load_outages(job_dir)
    require(not problems, f"invalid outage log: {job_dir}")
    if not results:
        return None, False
    path = results[0]
    raw = read(path)
    config = raw.get("config", {})
    task = config.get("task", {})
    agent = config.get("agent", {})
    kwargs = agent.get("kwargs", {})
    job_config = read(job_dir / "config.json")
    datasets = job_config.get("datasets", [])
    require(raw.get("task_name") in (binding["task"], "terminal-bench/" + binding["task"])
            and task.get("source") == manifest["dataset"]
            and (raw.get("agent_info") or {}).get("name") == "flywheel"
            and kwargs.get("fw_model") == binding["model"]
            and kwargs.get("matrix_binding") == str(binding_path)
            and len(datasets) == 1 and datasets[0].get("ref") == manifest["dataset_digest"]
            and datasets[0].get("task_names") == ["terminal-bench/" + binding["task"]],
            f"Harbor result provenance mismatch: {path}")
    row = classify(raw, path.parent, job_dir)
    row["artifact"] = str(path)
    outage = bool(outages and row["status"] != "pass" and outage_overlap(job_dir, raw))
    if outage:
        return row, True
    observed_binding = path.parent / "agent" / "matrix-binding.json"
    observed_path = path.parent / "agent" / "matrix-execution.json"
    require(observed_binding.exists() and observed_binding.read_bytes() == binding_path.read_bytes()
            and observed_path.exists(), f"missing or changed agent binding: {path}")
    observed = read(observed_path)
    arch = observed.get("architecture")
    expected_wall = min(binding["wall_cap"], int(manifest["tasks"][binding["task"]]["agent"] - 60))
    require(arch in ARCHES and observed.get("binary_sha256") == binding["binaries"][arch]
            and observed.get("wall_cap") == expected_wall and observed.get("turn_cap") == binding["turn_cap"]
            and observed.get("model") == binding["model"] and observed.get("task") == binding["task"],
            f"agent execution mismatch: {path}")
    row["agent_seconds"] = seconds((raw.get("agent_execution") or {}).get("started_at"),
                                   (raw.get("agent_execution") or {}).get("finished_at"))
    row["trial_seconds"] = seconds(raw.get("started_at"), raw.get("finished_at"))
    row["telemetry"] = telemetry(observed_path.parent / "fw_transcript.jsonl")
    return row, False


def new_binding(manifest, cell, stage, task, attempt):
    harness, backend = context(manifest, cell)
    return dict(matrix_id=manifest["matrix_id"], cell=cell, stage=stage, task=task,
                attempt=attempt, model=backend["model"], engine_url=backend["engine_url"],
                host_endpoint=backend["host_endpoint"], dist_dir=harness["dist_dir"],
                binaries=harness["binaries"], wall_cap=900, turn_cap=120)


def command(binding_path, job, task, dry=False):
    args = ["bash", str(HERE / "run-tb21.sh"), "--harness", "flywheel",
            "--job-name", job, "--include", task, "--matrix-binding", str(binding_path)]
    return args + ["--dry-run"] if dry else args


@contextmanager
def lease():
    LEASE.parent.mkdir(parents=True, exist_ok=True)
    LEASE.mkdir()
    token = secrets.token_hex(24)
    marker = LEASE / "matrix-token"
    pid = LEASE / "pid"
    try:
        marker.write_text(token + "\n")
        pid.write_text(str(os.getpid()) + "\n")
        yield token
    finally:
        marker.unlink(missing_ok=True)
        pid.unlink(missing_ok=True)
        LEASE.rmdir()


def request(url, data=None, timeout=3):
    req = Request(url, data=json.dumps(data).encode() if data is not None else None,
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=timeout) as response:
        return json.load(response)


@contextmanager
def engine(backend, logfile):
    url = backend["host_endpoint"]
    try:
        request(url + "/models")
    except OSError:
        pass
    else:
        raise ValueError(f"server already serves {url}")
    with logfile.open("a") as output:
        proc = subprocess.Popen(backend["argv"], cwd="/", stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True)
        try:
            deadline = time.monotonic() + 180
            while True:
                require(proc.poll() is None, f"engine exited; see {logfile}")
                require(time.monotonic() < deadline, f"engine startup timed out; see {logfile}")
                try:
                    models = request(url + "/models")
                    break
                except (OSError, ValueError):
                    time.sleep(1)
            require({m["id"] for m in models["data"]} == {backend["model"]},
                    f"wrong model from engine: {models}")
            warm = request(url + "/chat/completions", data={"model": backend["model"],
                           "messages": [{"role": "user", "content": "Reply with OK."}],
                           "temperature": 0, "max_tokens": 16}, timeout=120)
            require(bool(warm.get("choices")), "warmup returned no choice")
            yield
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()


def run_trial(manifest, workspace, state, plan, task, token):
    cell, stage, attempt = (plan[k] for k in ("cell", "stage", "attempt"))
    key = trial_key(cell, stage, task, attempt)
    record = state["trials"].setdefault(key, {"runs": []})
    binding = new_binding(manifest, cell, stage, task, attempt)
    runs = record["runs"]
    run = runs[-1] if runs and not runs[-1].get("closed") else None
    if run is None:
        held = sum(len(value["runs"]) for k, value in state["trials"].items() if not k.startswith("P0/"))
        dev = sum(len(value["runs"]) for k, value in state["trials"].items() if k.startswith("P0/"))
        if stage == "P0":
            require(dev < 16 and len(runs) < 2, "development trial ceiling reached")
        else:
            require(held < HELD_LIMIT, "held-out trial ceiling reached")
        job = f"matrix-{manifest['matrix_id'][:16]}-{stage.lower()}-{cell}-{task}-{attempt}-{len(runs)+1}"
        run = {"job": job}
        runs.append(run)
        write(workspace / "state.json", state)
    job = run["job"]
    binding_path = workspace / (job + ".json")
    if binding_path.exists():
        require(read(binding_path) == binding, f"changed binding for {job}")
    else:
        write(binding_path, binding)
    job_dir = JOBS / job
    if not job_dir.exists():
        env = dict(os.environ, TB_MATRIX_LEASE=token)
        result = subprocess.run(command(binding_path, job, task), env=env, check=False)
        run["exit"] = result.returncode
        write(workspace / "state.json", state)
    require(job_dir.exists(), f"Harbor did not start: {job}; see runner output")
    row, outage = collect(manifest, job_dir, binding, binding_path)
    if row is None:
        # Keep the original job. Only a user interruption may resume without a result.
        require(run.get("exit") in (None, -signal.SIGINT, 130),
                f"Harbor exited without an auditable result: {job} (exit {run.get('exit')})")
        run["closed"] = "interrupted"
        write(workspace / "state.json", state)
        raise ValueError(f"preserved incomplete trial {job}; rerun the matrix command to resume")
    if outage:
        already_replaced = any(x.get("closed") == "outage" for x in runs[:-1])
        outages = sum(run.get("closed") == "outage" for value in state["trials"].values()
                      for run in value["runs"])
        require(not already_replaced and outages < OUTAGE_LIMIT,
                f"outage replacement cap reached: {job}")
        run["closed"] = "outage"
        write(workspace / "state.json", state)
        raise ValueError(f"recorded outage for {job}; rerun to use the one replacement")
    run["closed"] = "complete"
    record["row"] = row
    write(workspace / "state.json", state)
    return row


def public_batch(plan):
    if plan is None:
        return None
    return {**{k: v for k, v in plan.items() if k != "tasks"}, "task_count": len(plan["tasks"])}


def report(workspace, manifest, state, next_batch, details):
    value = {"matrix_id": manifest["matrix_id"], "label": "INTERNAL / CAPPED",
             "next": public_batch(next_batch), "contamination": manifest["contamination"],
             "details": details, "trials": state["trials"]}
    write(workspace / "results.json", value)
    lines = ["# Flywheel stack selection", "", "**INTERNAL / CAPPED**", "",
             f"Decision: {details.get('decision', 'in progress')}", ""]
    if next_batch:
        lines += [f"Next: {next_batch['stage']} / {next_batch['cell']} "
                  f"({len(next_batch['tasks'])} tasks)", ""]
    for field in ("screen", "selection", "confirm", "repeat"):
        data = details.get(field)
        if data:
            lines.extend([f"## {field.title()}", "", "```json", encoded(data).rstrip(), "```", ""])
    lines += ["## Completed trials", "", "| Trial | Result | Agent seconds | Whole-trial seconds |",
              "| --- | --- | ---: | ---: |"]
    for key, value in state["trials"].items():
        row = value.get("row", {})
        lines.append(f"| {key} | {row.get('status', 'incomplete')} | "
                     f"{row.get('agent_seconds', '')} | {row.get('trial_seconds', '')} |")
    (workspace / "report.md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("freeze").add_argument("spec", type=Path)
    sub.add_parser("status")
    sub.add_parser("dry-run")
    run = sub.add_parser("run")
    run.add_argument("--through", choices=("P0", "A", "B", "R"), required=True)
    approve = sub.add_parser("approve")
    approve.add_argument("matrix_id")
    approve.add_argument("finalist")
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    if args.action == "freeze":
        manifest = freeze(workspace, args.spec)
        print(manifest["matrix_id"])
        return
    manifest = read(workspace / "freeze.json")
    check_frozen(manifest)

    def current():
        state = read(workspace / "state.json")
        require(state["matrix_id"] == manifest["matrix_id"], "state belongs to a different matrix")
        plan, details = schedule(manifest, state)
        return state, plan, details

    if args.action == "status":
        state, plan, details = current()
        print(encoded({"next": public_batch(plan), **details}), end="")
        return
    if args.action == "dry-run":
        _, plan, details = current()
        print(encoded({"next": public_batch(plan), **details}), end="", flush=True)
        # Dry-run every build/load path on one dev task. Live commands share this construction.
        with tempfile.TemporaryDirectory(prefix="flywheel-matrix-") as tmp:
            for name in sorted(manifest["cells"]):
                check_cell(manifest, name, verify_artifacts=False)
                binding_path = Path(tmp) / (name + ".json")
                write(binding_path, new_binding(manifest, name, "P0", "fix-git", 1))
                subprocess.run(command(binding_path, "matrix-preview-" + name, "fix-git", True),
                               check=True)
        return
    with lease() as token:
        state, plan, details = current()
        if args.action == "approve":
            require(details.get("decision") == "waiting for owner approval"
                    and args.matrix_id == manifest["matrix_id"] and args.finalist == details["finalist"],
                    "approval must name the frozen matrix and eligible finalist")
            state["approval"] = {"matrix_id": args.matrix_id, "finalist": args.finalist}
            write(workspace / "state.json", state)
            return
        stages = ("P0", "A", "B", "C", "R")
        while plan and stages.index(plan["stage"]) <= stages.index(args.through):
            cell = plan["cell"]
            check_cell(manifest, cell)
            _, backend = context(manifest, cell)
            logfile = workspace / f"engine-{plan['stage']}-{cell}.log"
            try:
                with engine(backend, logfile):
                    for task in plan["tasks"]:
                        row = run_trial(manifest, workspace, state, plan, task, token)
                        print(f"{plan['stage']} {cell} {task} {row['status']}", flush=True)
                        require(row["status"] in ("pass", "fail"), "unresolved trial error")
            finally:
                state, plan, details = current()
                report(workspace, manifest, state, plan, details)
        report(workspace, manifest, state, plan, details)
        print(encoded({"next": public_batch(plan), **details}), end="")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, KeyboardInterrupt) as error:
        raise SystemExit(f"matrix stopped: {error}") from error
