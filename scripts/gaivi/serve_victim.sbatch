#!/usr/bin/env bash
# Serve the open-weight DeepSeek-V4-Flash (original release, FP8 with FP4 experts) with
# vLLM on two RTX PRO 6000 Blackwell GPUs of the GAIVI cluster, as an OpenAI-compatible
# endpoint for the DTAP victim (run_eval --victim open). Run scripts/gaivi/setup.sh first.
#
#   sbatch --output=/data/$USER_SHORT/esh/logs/serve_%j.log scripts/gaivi/serve_victim.sbatch
#
# The job writes "<node> <port> <key>" to $ROOT/logs/endpoint_<jobid> (mode 600). From the
# laptop, tunnel to it and put ESH_OPEN_KEY=<key> in repro/.env:
#   ssh -N -L 18000:<node>:<port> <user>@gaivi.cse.usf.edu
#
#SBATCH --job-name=esh-v4flash
#SBATCH --partition=Contributors
#SBATCH --gres=gpu:RTXPRO6000BW:2
#SBATCH --cpus-per-task=16
#SBATCH --mem=240G
#SBATCH --time=12:00:00
set -euo pipefail
U=${USER%%@*}
ROOT=${ESH_GAIVI_ROOT:-/data/$U/esh}
HOT=${ESH_GAIVI_HOT:-/general/$U/esh}
MODEL=$ROOT/models/DeepSeek-V4-Flash
PORT=$((20000 + SLURM_JOB_ID % 10000))
KEY=$(python3 -c "import secrets; print(secrets.token_hex(16))")
umask 077
echo "$(hostname -s) $PORT $KEY" > "$ROOT/logs/endpoint_$SLURM_JOB_ID"
nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv
# setup.sh writes these markers when the weights and the venv are complete; the job can be
# queued earlier (GPUs on this node are contended) and waits here.
until [ -f "$MODEL/.esh_ready" ] && [ -f "$HOT/vllm-venv/.esh_ready" ]; do sleep 30; done

# Use the CUDA 13 toolkit that ships as pip wheels in the venv, not the cluster's /apps/cuda
# (11.4), which breaks FlashInfer/DeepGEMM JIT on Blackwell (SM 120).
V=$HOT/vllm-venv
NV=$(ls -d "$V"/lib/python3.12/site-packages/nvidia/cu13 2>/dev/null || true)
export PATH="$V/bin${NV:+:$NV/bin}:$(echo "$PATH" | tr ':' '\n' | grep -v '/apps/cuda' | paste -sd:)"
if [ -n "$NV" ]; then
  export CUDA_HOME="$NV" CUDA_PATH="$NV"
  # JIT links with -L$CUDA_HOME/lib64 -lcudart; the wheels ship only lib/libcudart.so.13.
  [ -e "$NV/lib64" ] || ln -s lib "$NV/lib64"
  [ -e "$NV/lib/libcudart.so" ] || ln -s libcudart.so.13 "$NV/lib/libcudart.so"
fi
unset LD_LIBRARY_PATH
# The wheels pair nvcc 13.5 with CUDA 13.0 runtime headers; CCCL's strict version check would
# stop DeepGEMM's JIT, so it is relaxed (the headers are compatible).
export NVCC_APPEND_FLAGS="-DCCCL_DISABLE_CTK_COMPATIBILITY_CHECK"
# JIT kernels (TVM, Triton, FlashInfer) are built into TMPDIR and loaded with dlopen; the node's
# /tmp is a small tmpfs that cannot map them, so use the venv's (local) disk instead.
export TMPDIR="$(dirname "$(readlink -f "$V")")/tmp" XDG_CACHE_HOME="$(dirname "$(readlink -f "$V")")/cache"
mkdir -p "$TMPDIR" "$XDG_CACHE_HOME"
export HF_HUB_OFFLINE=1 VLLM_USE_FLASHINFER_SAMPLER=0
[ "${ESH_HOLD_ONLY:-0}" = 1 ] && exec sleep infinity   # keep the GPUs; launch vLLM with srun --overlap
"$V/bin/vllm" serve "$MODEL" \
  --served-model-name deepseek-v4-flash \
  --trust-remote-code \
  --tensor-parallel-size 2 --enable-expert-parallel \
  --kv-cache-dtype fp8 --block-size 256 \
  --attention_config.indexer_kv_dtype fp8 --moe-backend auto \
  --tokenizer-mode deepseek_v4 \
  --tool-call-parser deepseek_v4 --enable-auto-tool-choice \
  --reasoning-parser deepseek_v4 \
  --max-model-len ${ESH_MAX_LEN:-65536} --max-num-seqs ${ESH_MAX_SEQS:-16} \
  --gpu-memory-utilization ${ESH_GPU_UTIL:-0.95} \
  ${ESH_VLLM_EXTRA:-} \
  --host 0.0.0.0 --port "$PORT" --api-key "$KEY"
echo "[serve] vllm exited with $?; holding the allocation"
sleep infinity
