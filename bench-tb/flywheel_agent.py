"""flywheel — Harbor custom agent for Terminal-Bench 2.0.

Runs the static Linux build of flywheel inside the task container,
talking to the host's OpenAI-compatible engine (Splash) via
host.docker.internal. Non-interactive one-shot mode per task.

usage:
  harbor run -d terminal-bench/terminal-bench-2 \
    --agent-import-path flywheel_agent:FlywheelAgent \
    -k engine_url=http://host.docker.internal:8312/v1 \
    --include-task-name <task>
"""

import hashlib
import json
import re
import shlex
from pathlib import Path

from harbor.agents.base import BaseAgent
from harbor.agents.installed.base import (
    ApiError,
    ContextWindowExceededError,
    NonZeroAgentExitCodeError,
)
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

DIST = Path(__file__).resolve().parent.parent / "dist"
TIMEOUTS_TSV = Path(__file__).resolve().parent / "tb21-timeouts.tsv"
# context-size wording; also inside HTTP 500 and 200-body errors (harvest_tb21 uses the same)
CONTEXT_OVERFLOW = re.compile(
    r"context.{0,24}(length|window|size|limit)|maximum context|prompt is too long|exceeds? the context",
    re.IGNORECASE,
)
# flywheel stops itself at -W: requests, commands and gates are cut to the time left (src/agent.c).
# The margin leaves time to write the logs before Harbor's kill (asyncio.wait_for), which is still
# the hard cap. Not yet smoke-tested: see bench/PROTOCOL.md.
WALL_MARGIN_SEC = 60
# per-command limit (-t), a flywheel setting chosen in FW-TBTIME. It is not matched to Terminus 2:
# Terminus 2 sends commands non-blocking and waits min(duration, 60) s without killing them
# (terminus_2.py:1400, :1434). flywheel gates get 2x -t. -W cuts both to the time left.
CMD_TIMEOUT_SEC = 180
# -T must not bind before -W; the largest tb21 budget is 12000 s and a model turn takes >1 s
MAX_TURNS = 20000


def task_budget_sec(task_name: str, multiplier: float, table: Path = TIMEOUTS_TSV) -> float:
    """Harbor's agent timeout for one task: task.toml agent.timeout_sec x timeout_multiplier.

    Harbor applies it with asyncio.wait_for around the agent's run() (trial/trial.py:784) and
    passes custom agents only their -k kwargs (agents/factory.py:30), so the agent looks it up
    in tb21-timeouts.tsv, which records the task.toml values of the pinned dataset.
    """
    for line in table.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        name, agent_sec, *_ = line.split("\t")
        if name == task_name:
            return float(agent_sec) * multiplier
    raise KeyError(f"no agent timeout for task {task_name!r} in {table.name}")


def wall_limit_sec(budget_sec: float) -> int:
    """flywheel -W for a Harbor budget. -W 0 means unlimited in flywheel, so refuse it."""
    wall = int(budget_sec - WALL_MARGIN_SEC)
    if wall <= 0:
        raise ValueError(
            f"budget {budget_sec:g} s leaves no flywheel wall limit after the "
            f"{WALL_MARGIN_SEC} s margin"
        )
    return wall


class FlywheelAgent(BaseAgent):
    def __init__(self, *args, **kwargs):
        self._engine_url = kwargs.pop("engine_url", "http://host.docker.internal:8312/v1")
        self._model = kwargs.pop("fw_model", "local/qwen-pi4")
        # set by run-tb21.sh to the same --timeout-multiplier that Harbor applies
        self._timeout_multiplier = float(kwargs.pop("timeout_multiplier", 1.0))
        binding = kwargs.pop("matrix_binding", None)
        self._binding_bytes = Path(binding).read_bytes() if binding is not None else None
        self._binding = json.loads(self._binding_bytes) if binding is not None else None
        if binding is not None:
            required = {"matrix_id", "cell", "stage", "attempt", "task", "model", "engine_url", "host_endpoint", "dist_dir", "binaries", "turn_cap", "wall_cap"}
            if not isinstance(self._binding, dict) or set(self._binding) != required:
                raise ValueError("invalid matrix binding fields")
            for key in ("matrix_id", "cell", "stage", "task", "model", "engine_url", "host_endpoint"):
                if not isinstance(self._binding[key], str) or not self._binding[key]:
                    raise ValueError(f"invalid matrix binding {key}")
            if type(self._binding["attempt"]) is not int or self._binding["attempt"] < 1:
                raise ValueError("invalid matrix binding attempt")
            if type(self._binding["turn_cap"]) is not int or self._binding["turn_cap"] != 120:
                raise ValueError("invalid matrix turn cap")
            if type(self._binding["wall_cap"]) is not int or not 60 < self._binding["wall_cap"] <= 900:
                raise ValueError("invalid matrix wall cap")
            dist_dir = Path(self._binding["dist_dir"])
            if not dist_dir.is_absolute() or not dist_dir.is_dir():
                raise ValueError("matrix dist_dir must be an existing absolute directory")
            binaries = self._binding["binaries"]
            if not isinstance(binaries, dict) or set(binaries) != {"amd64", "arm64"} or any(not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h) for h in binaries.values()):
                raise ValueError("invalid matrix binary hashes")
            if self._model != self._binding["model"] or self._engine_url != self._binding["engine_url"]:
                raise ValueError("matrix CLI binding disagrees with model or engine URL")
        self._binary_sha = None
        self._arch = None
        super().__init__(*args, **kwargs)

    @staticmethod
    def name() -> str:
        return "flywheel"

    def version(self) -> str | None:
        return "0.2"

    async def setup(self, environment: BaseEnvironment) -> None:
        """Pick the right arch binary and upload it into the container."""
        arch = "arm64"
        try:
            res = await environment.exec("uname -m", timeout_sec=15)
            out = (res.stdout or "").strip()
        except Exception:
            if self._binding:
                raise
            out = ""
        if out in ("x86_64", "amd64"):
            arch = "amd64"
        elif self._binding and out not in ("aarch64", "arm64"):
            raise RuntimeError(f"unsupported task architecture {out!r}")
        root = Path(self._binding["dist_dir"]) if self._binding else DIST
        binary = root / f"flywheel-linux-{arch}"
        if not binary.exists():
            raise FileNotFoundError(
                f"{binary} missing — run bench-tb/build-zig.sh first"
            )
        if self._binding:
            self._binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            if self._binary_sha != self._binding["binaries"][arch]:
                raise RuntimeError(f"matrix binary hash mismatch for {arch}")
        self._arch = arch
        await environment.upload_file(binary, "/usr/local/bin/flywheel")
        await environment.exec("chmod +x /usr/local/bin/flywheel", timeout_sec=15)

    async def run(
        self,
        instruction: str,
        environment: BaseEnvironment,
        context: AgentContext,
    ) -> None:
        binding = self._binding
        budget = task_budget_sec(environment.environment_name, self._timeout_multiplier)
        wall = wall_limit_sec(budget)
        turns = MAX_TURNS
        if binding:
            task = environment.environment_name.removeprefix("terminal-bench/")
            if task != binding["task"]:
                raise RuntimeError("matrix task binding mismatch")
            if self._arch is None or self._binary_sha is None:
                raise RuntimeError("matrix binary was not validated in setup")
            wall = min(wall, binding["wall_cap"])
            turns = binding["turn_cap"]
            (self.logs_dir / "matrix-binding.json").write_bytes(self._binding_bytes)
            (self.logs_dir / "matrix-execution.json").write_text(json.dumps({
                "architecture": self._arch, "binary_sha256": self._binary_sha,
                "wall_cap": wall, "turn_cap": turns, "model": self._model, "task": task,
            }, sort_keys=True) + "\n")
        # write the instruction into the container (avoids quoting hell)
        instr = shlex.quote(instruction)
        await environment.exec(
            f"printf %s {instr} > /tmp/fw_instruction.txt",
            timeout_sec=15,
        )
        env = {
            "FW_ENDPOINT": self._engine_url,
            "HOME": "/root",
        }
        if self._model:
            env["FW_MODEL"] = self._model
        cmd = (
            "cd /app 2>/dev/null || cd /; "
            # the task container is throwaway and tasks write outside /app;
            # there is no sandbox on Linux, so --unsafe is required there
            f"flywheel -q --allow-outside-writes --unsafe "
            f"-f /tmp/fw_instruction.txt -T {turns} "
            f"-W {wall} -t {CMD_TIMEOUT_SEC} --transcript /tmp/fw_transcript.jsonl "
            "> /tmp/fw_out.log 2>&1; echo FW_EXIT_$?"
        )
        try:
            res = await environment.exec(cmd, env=env, timeout_sec=wall + 120)
            out = res.stdout or ""
            self.logger.info("flywheel exec tail: %s", out[-400:])
            await self._raise_on_failure(environment, out)
        finally:
            for name in ("fw_out.log", "fw_transcript.jsonl"):
                try:
                    await environment.download_file(f"/tmp/{name}", self.logs_dir / name)
                except Exception as e:
                    self.logger.warning("log capture %s failed: %s", name, e)

    async def _raise_on_failure(self, environment: BaseEnvironment, out: str) -> None:
        """Turn flywheel's exit status into the exception Harbor records.

        src/main.c exits 0 on finish=done and 1 on every other finish, so a normal task end
        (turns, wall, aborted) and a failed model request (error:...) differ only in the
        summary line.
        """
        m = re.search(r"FW_EXIT_(\d+)", out)
        code = int(m.group(1)) if m else None
        if code == 0:
            return
        res = await environment.exec(
            "grep -o 'flywheel: finish=.*' /tmp/fw_out.log | tail -n 1", timeout_sec=15
        )
        line = (res.stdout or "").strip()
        # no " turns=": a multi-line server error cut the summary line short
        m = re.match(r"flywheel: finish=(.*?)(?: turns=\d+|$)", line)
        finish = m.group(1) if m else None
        if code == 1 and finish is not None:
            if not finish.startswith("error:"):
                return
            if finish.startswith("error:status 4") and "context" in finish.lower():
                raise ContextWindowExceededError(f"flywheel {finish}")
            if CONTEXT_OVERFLOW.search(finish):
                raise ContextWindowExceededError(f"flywheel {finish}")
            raise ApiError(f"flywheel engine failure: {finish}")
        raise NonZeroAgentExitCodeError(f"flywheel exit status {code}: {line or 'no summary line'}")
