"""Offline scheduling and provenance regressions for the internal matrix."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import matrix_tb21 as m


def fixture():
    return {
        "matrix_id": "frozen",
        "backends": {"pi": {}},
        "cells": {m.H0: {"backend": "pi"}, m.H1: {"backend": "pi"}},
        "partitions": {"A": list("abcdefgh"), "B": [f"b{i}" for i in range(12)],
                       "C": [f"c{i}" for i in range(19)], "R": [f"c{i}" for i in range(10)]},
    }, {"trials": {}}


def finish(state, plan, duration=10, status="pass"):
    for task in plan["tasks"]:
        state["trials"][m.trial_key(plan["cell"], plan["stage"], task, plan["attempt"])] = {
            "row": {"status": status, "agent_seconds": duration, "trial_seconds": duration + 5,
                    "telemetry": {"calls": 1}},
            "runs": [],
        }


class MatrixTests(unittest.TestCase):
    def test_split_reproducible_disjoint_and_exposure(self):
        tasks = {f"task{i}": {"family": str(i % 11), "agent": 900 * (i % 5 + 1)}
                 for i in range(88)}
        tasks[m.EXPOSED] = {"family": "misc", "agent": 1200}
        dev = list(tasks)[:10]
        ledger = {m.EXPOSED: ["prior run"], "task30": ["benchmark log"]}
        split = m.partitions(tasks, dev, ledger)
        self.assertEqual(split, m.partitions(dict(reversed(list(tasks.items()))), dev, ledger))
        self.assertEqual(split["A"][0], m.EXPOSED)
        self.assertEqual([len(split[x]) for x in "DABCR"], [10, 8, 12, 58, 10])
        self.assertEqual(len(set(sum((split[x] for x in "DABC"), []))), 88)
        self.assertTrue(set(split["R"]) <= set(split["C"]))
        self.assertNotIn("task30", split["C"])

    def test_owner_checkpoint_and_confirmation_order(self):
        manifest, state = fixture()
        seen = []
        while True:
            plan, details = m.schedule(manifest, state)
            if plan is None:
                break
            seen.append((plan["stage"], plan["cell"], len(plan["tasks"])))
            finish(state, plan, 5 if plan["cell"] == m.H1 else 10)
        self.assertEqual(details["decision"], "waiting for owner approval")
        self.assertEqual(details["finalist"], m.H1)
        self.assertEqual(seen[:6], [("P0", m.H0, 1), ("P0", m.H1, 1),
                                    ("A", m.H0, 4), ("A", m.H1, 4),
                                    ("A", m.H0, 4), ("A", m.H1, 4)])
        self.assertEqual(seen[-2:], [("B", m.H0, 12), ("B", m.H1, 12)])
        state["approval"] = {"matrix_id": "stale", "finalist": m.H1}
        self.assertIsNone(m.schedule(manifest, state)[0])
        state["approval"]["matrix_id"] = manifest["matrix_id"]
        confirm = []
        for _ in range(4):
            plan, _ = m.schedule(manifest, state)
            confirm.append((plan["stage"], plan["cell"], plan["attempt"]))
            finish(state, plan, 5 if plan["cell"] == m.H1 else 10)
        self.assertEqual(confirm, [("C", m.H0, 1), ("C", m.H1, 1),
                                   ("R", m.H1, 2), ("R", m.H0, 2)])
        self.assertEqual(m.schedule(manifest, state)[1]["decision"], m.H1)

    def test_early_stop_does_not_expand(self):
        manifest, state = fixture()
        for _ in range(4):
            plan, _ = m.schedule(manifest, state)
            failed = plan["cell"] == m.H1 and plan["stage"] == "A"
            finish(state, plan, status="fail" if failed else "pass")
        plan, details = m.schedule(manifest, state)
        self.assertIsNone(plan)
        self.assertEqual(details["decision"], "keep incumbent")
        self.assertIn("stop", details["screen"][m.H1])

    def test_lease_is_exclusive_and_released(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "LEASE", Path(tmp) / "lock"):
            with m.lease() as token:
                self.assertEqual((m.LEASE / "matrix-token").read_text().strip(), token)
                with self.assertRaises(FileExistsError), m.lease():
                    self.fail("a second runner acquired the same lease")
            self.assertFalse(m.LEASE.exists())

    def test_result_gate_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            job = ws / "job"
            trial = job / "trial-one"
            (trial / "agent").mkdir(parents=True)
            binding = {"task": "fix-git", "model": "local/test", "wall_cap": 900, "turn_cap": 120,
                       "binaries": {"arm64": "binary"}}
            binding_path = ws / "binding.json"
            m.write(binding_path, binding)
            manifest = {"dataset": m.DATASET, "dataset_digest": "sha256:dataset",
                        "tasks": {"fix-git": {"agent": 900}}}
            m.write(job / "config.json", {"datasets": [
                {"ref": "sha256:dataset", "task_names": ["terminal-bench/fix-git"]}]})
            begin, end = ("2026-11-30T00:00:00+00:00", "2026-11-30T00:00:30+00:00")
            raw = {
                "task_name": "terminal-bench/fix-git", "agent_info": {"name": "flywheel"},
                "config": {"task": {"source": m.DATASET}, "agent": {
                    "kwargs": {"fw_model": binding["model"], "matrix_binding": str(binding_path)}}},
                "started_at": begin, "finished_at": end,
                "agent_execution": {"started_at": begin, "finished_at": end},
                "verifier_result": {"rewards": {"reward": 1.0}},
            }
            self.assertEqual(m.collect(manifest, job, binding, binding_path), (None, False))
            m.write(trial / "result.json", raw)
            with self.assertRaisesRegex(ValueError, "missing or changed agent binding"):
                m.collect(manifest, job, binding, binding_path)
            m.write(trial / "agent" / "matrix-binding.json", binding)
            m.write(trial / "agent" / "matrix-execution.json", {
                "architecture": "arm64", "binary_sha256": "binary", "turn_cap": 120,
                "wall_cap": 840, "model": binding["model"], "task": "fix-git"})
            row, outage = m.collect(manifest, job, binding, binding_path)
            self.assertEqual((row["status"], row["agent_seconds"], outage), ("pass", 30, False))
            raw["verifier_result"]["rewards"]["reward"] = 0
            m.write(trial / "result.json", raw)
            self.assertFalse(m.collect(manifest, job, binding, binding_path)[1])
            (job / "outages.jsonl").write_text(json.dumps({"start": begin, "end": end}) + "\n")
            self.assertTrue(m.collect(manifest, job, binding, binding_path)[1])
            (job / "unexpected").mkdir()
            m.write(job / "unexpected" / "result.json", raw)
            with self.assertRaisesRegex(ValueError, "duplicate Harbor trials"):
                m.collect(manifest, job, binding, binding_path)

    def test_runner_dry_run_binds_one_model_and_one_exact_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binding.json"
            m.write(path, {
                "task": "fix-git", "model": "local/example",
                "host_endpoint": "http://127.0.0.1:8999/v1",
                "engine_url": "http://host.docker.internal:8999/v1",
            })
            command = m.command(path, "matrix-regression-preview", "fix-git", dry=True)
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn("--ak fw_model=local/example", result.stdout)
            self.assertIn("--ak engine_url=http://host.docker.internal:8999/v1", result.stdout)
            self.assertEqual(result.stdout.count("--ak fw_model="), 1)
            self.assertIn("--include-task-name terminal-bench/fix-git", result.stdout)
            wrong = m.command(path, "matrix-regression-preview", "chess-best-move", dry=True)
            self.assertNotEqual(subprocess.run(wrong, capture_output=True).returncode, 0)

    def test_resume_reconciles_a_finished_job_before_launching_anything(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            jobs = ws / "jobs"
            manifest, state = fixture()
            manifest["backends"]["pi"] = {"model": "local/test", "engine_url": "http://container",
                                          "host_endpoint": "http://127.0.0.1"}
            manifest["cells"][m.H0].update(dist_dir=tmp, binaries={})
            task = "fix-git"
            plan = m.batch(m.H0, "P0", [task])
            job = "interrupted-after-finish"
            (jobs / job).mkdir(parents=True)
            key = m.trial_key(m.H0, "P0", task, 1)
            state["trials"][key] = {"runs": [{"job": job}]}
            m.write(ws / (job + ".json"), m.new_binding(manifest, m.H0, "P0", task, 1))
            row = {"status": "pass", "agent_seconds": 5, "trial_seconds": 10}
            with patch.object(m, "JOBS", jobs), patch.object(m, "collect", return_value=(row, False)), \
                    patch.object(m.subprocess, "run", side_effect=AssertionError("duplicate launch")):
                self.assertEqual(m.run_trial(manifest, ws, state, plan, task, "token"), row)
            saved = m.read(ws / "state.json")["trials"][key]
            self.assertEqual(saved, {"row": row, "runs": [{"job": job, "closed": "complete"}]})

    def test_sealed_report_does_not_print_task_ids(self):
        manifest, state = fixture()
        plan = m.batch(m.H0, "C", manifest["partitions"]["C"])
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            manifest["contamination"] = {}
            m.report(ws, manifest, state, plan, {"decision": "in progress"})
            report = json.loads((ws / "results.json").read_text())
            self.assertEqual(report["next"], {"stage": "C", "cell": m.H0,
                                              "attempt": 1, "task_count": 19})


if __name__ == "__main__":
    unittest.main()
