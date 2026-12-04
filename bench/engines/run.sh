#!/bin/bash
# Engine concurrency matrix. One server at a time on :8313.
# usage: run.sh <arm>...   (arms: llama llama-mtp splash vllm-mlx mlx-lm sushi-qnext)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/results.csv; LOGS=$HERE/logs; PORT=8313
M=$HOME/models; Q4=$M/qwen4-35b-gguf; Q27=$M/qwen27-oq4e-mtp
LLAMA=$M/llama.cpp-master/build/bin/llama-server
SUSHI=$HOME/.sushi/versions/1.9.0/sushi-macos-arm64/sushi
QN=$HOME/.sushi/models/beamster/Qwen3.8-Flash-Next-Sushi-STQ-2.75bpw
DRAFT=$(ls -d "$HOME"/.cache/huggingface/hub/models--z-lab--Qwen3.8-27B-DFlash2/snapshots/* 2>/dev/null | head -1)
CTX=32768; SLOTS=4
STARTUP_DEADLINE_S=600   # wall-clock budget for a server to answer a tiny completion
mkdir -p "$LOGS"
SPID=""; CAP=none

port_busy() { lsof -ti tcp:$PORT -sTCP:LISTEN >/dev/null 2>&1; }

if port_busy; then echo "ABORT: :$PORT busy"; exit 1; fi

stop_server() {  # SIGTERM first; SIGKILL only if the server ignores it for 60s
  [ -n "$SPID" ] || return 0
  kill -TERM "$SPID" 2>/dev/null
  for _ in $(seq 1 30); do kill -0 "$SPID" 2>/dev/null || break; sleep 2; done
  if kill -0 "$SPID" 2>/dev/null; then
    echo "SIGKILL $SPID: no exit after SIGTERM"; kill -KILL "$SPID" 2>/dev/null
  fi
  wait "$SPID" 2>/dev/null
  SPID=""
}
trap stop_server EXIT
trap 'exit 1' INT TERM

llama_args=(-m "$Q4/Qwen4-35B-A3B-UD-Q4_K_XL-00001-of-00002.gguf" --load-mode mmap -ot per_layer_token_embd=CPU
  --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0.0 -ngl 99 -c $((CTX * SLOTS)) -np $SLOTS --jinja
  --alias qwen4-35b-a3b --host 127.0.0.1 --port $PORT)

start_server() {
  local arm=$1 log=$LOGS/$1.log until
  case $arm in
    llama) (cd / && exec "$LLAMA" "${llama_args[@]}") >"$log" 2>&1 & MODEL=qwen4-35b-a3b ;;
    llama-mtp) (cd / && exec "$LLAMA" "${llama_args[@]}" -md "$Q4/mtp-Qwen4-35B-A3B-Q8_0.gguf" --spec-type draft-mtp --spec-draft-n-max 2) >"$log" 2>&1 & MODEL=qwen4-35b-a3b ;;
    splash) (cd / && exec splash serve --model local/qwen-oq4e --model-dir "$Q27" --draft-model "$DRAFT" --port $PORT --language-only --max-concurrent-requests $SLOTS --thinking-token-budget 512 --no-webui) >"$log" 2>&1 & MODEL=local/qwen-oq4e; CAP=512 ;;
    vllm-mlx) (cd / && exec vllm-mlx serve "$Q27" --served-model-name qwen27 --port $PORT --host 127.0.0.1 --continuous-batching --enable-prefix-cache --enable-auto-tool-choice --tool-call-parser auto) >"$log" 2>&1 & MODEL=qwen27 ;;
    mlx-lm) (cd / && exec mlx_lm.server --model "$Q27" --port $PORT --host 127.0.0.1 --decode-concurrency $SLOTS --prompt-concurrency $SLOTS) >"$log" 2>&1 & MODEL=$Q27 ;;
    sushi-qnext) (cd / && exec "$SUSHI" serve --model "$QN" --port $PORT --ctx-size $CTX --no-vision --memory-budget-gb 44 --no-loop --max-concurrent $SLOTS) >"$log" 2>&1 & MODEL=beamster/Qwen3.8-Flash-Next-Sushi-STQ-2.75bpw ;;
    *) echo "unknown arm $arm"; return 1 ;;
  esac
  SPID=$!
  until=$(( $(date +%s) + STARTUP_DEADLINE_S ))
  while [ "$(date +%s)" -lt "$until" ]; do
    kill -0 "$SPID" 2>/dev/null || { echo "server exited during startup"; return 1; }
    # a tiny completion proves the model is actually loaded
    if curl -sf -m 10 "http://127.0.0.1:$PORT/v1/chat/completions" -H 'Content-Type: application/json' \
      -d "{\"model\":\"$MODEL\",\"max_tokens\":4,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" >/dev/null; then
      # whatever answers on the port must be the process started here
      [ "$(lsof -ti tcp:$PORT -sTCP:LISTEN 2>/dev/null)" = "$SPID" ] && return 0
      echo "listener on :$PORT is not pid $SPID: $(lsof -ti tcp:$PORT -sTCP:LISTEN 2>/dev/null | tr '\n' ' ')"
      return 1
    fi
    sleep 2
  done
  echo "no healthy server within ${STARTUP_DEADLINE_S}s"
  return 1
}

for arm in "$@"; do
  echo "== $arm $(date +%T)"
  if port_busy; then echo "ABORT: :$PORT busy before $arm"; exit 1; fi
  if ! start_server "$arm"; then
    echo "FAIL start $arm: $(tail -3 "$LOGS/$arm.log" 2>/dev/null)"; stop_server; continue
  fi
  # 50 tool/plan probes once per model family, 10 elsewhere
  case $arm in llama|splash|sushi-qnext) plans=50 ;; *) plans=10 ;; esac
  # sampling, thinking and footprint are recorded per row by load.py
  python3 -I "$HERE/load.py" --base "http://127.0.0.1:$PORT/v1" --model "$MODEL" --engine "$arm" \
    --out "$OUT" --plan-probes "$plans" --server-pid "$SPID" --thinking-cap "$CAP" \
    || echo "FAIL probe $arm"
  stop_server
  sleep 15
done
echo ALL_DONE
