#!/usr/bin/env bash
# Same as `setup.sh weights` + `setup.sh vllm`, as a CPU job: long downloads and builds on the
# login node get killed. Resumes partial downloads.
#   sbatch --output=/data/<user>/esh/logs/setup_%j.log scripts/gaivi/setup.sbatch
#SBATCH --job-name=esh-setup
#SBATCH --partition=Contributors
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=03:00:00
set -uo pipefail
U=${USER%%@*}
export UV_CACHE_DIR=${UV_CACHE_DIR:-/general/$U/esh/.uv_cache}
cd "${SLURM_SUBMIT_DIR:-.}"
curl -s -m 10 -o /dev/null -w "internet: %{http_code}\n" https://huggingface.co || true
bash scripts/gaivi/setup.sh weights > "/data/$U/esh/logs/setup_weights.log" 2>&1 &
bash scripts/gaivi/setup.sh vllm > "/data/$U/esh/logs/setup_vllm.log" 2>&1 &
wait
tail -2 "/data/$U/esh/logs/setup_weights.log" "/data/$U/esh/logs/setup_vllm.log"
