#!/usr/bin/env bash
# Run once on the GAIVI login node (USF VPN required):
#   bash scripts/gaivi/setup.sh weights   # open-weight DeepSeek-V4-Flash, pinned revision (~160 GB)
#   bash scripts/gaivi/setup.sh vllm      # vLLM in a uv virtualenv
# Paths can be changed with ESH_GAIVI_ROOT (large files) and ESH_GAIVI_HOT (venv).
set -euo pipefail
U=${USER%%@*}   # GAIVI reports user@forest.usf.edu
ROOT=${ESH_GAIVI_ROOT:-/data/$U/esh}
HOT=${ESH_GAIVI_HOT:-/general/$U/esh}
REPO=deepseek-ai/DeepSeek-V4-Flash
REV=60d8d70770c6776ff598c94bb586a859a38244f1   # the original V4-Flash release, not -0731
mkdir -p "$ROOT/models" "$ROOT/logs" "$HOT"

case "${1:-}" in
weights)
  export HF_HOME="$ROOT/.hf_cache" HF_TOKEN_PATH="$HOME/.cache/huggingface/token"
  python3 -c "import sys; from huggingface_hub import snapshot_download as d; \
d(sys.argv[1], revision=sys.argv[2], local_dir=sys.argv[3], ignore_patterns=['assets/*'], max_workers=int(__import__('os').getenv('HF_MAX_WORKERS', '16')))" \
     "$REPO" "$REV" "$ROOT/models/DeepSeek-V4-Flash"
  python3 - "$ROOT/models/DeepSeek-V4-Flash" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
need = set(json.loads((d / "model.safetensors.index.json").read_text())["weight_map"].values())
miss = [f for f in need if not (d / f).exists()]
print(f"[setup] {len(need) - len(miss)}/{len(need)} weight shards present", "MISSING: " + ", ".join(miss) if miss else "")
sys.exit(1 if miss else 0)
PY
  touch "$ROOT/models/DeepSeek-V4-Flash/.esh_ready"
  ;;
vllm)
  command -v uv >/dev/null || python3 -m pip install --user -q uv
  export PATH="$HOME/.local/bin:$PATH" UV_LINK_MODE=copy UV_CACHE_DIR=${UV_CACHE_DIR:-/tmp/$U-uv-cache}
  uv venv --python 3.12 "$HOT/vllm-venv"
  uv pip install --python "$HOT/vllm-venv/bin/python" "vllm${VLLM_SPEC:-}"
  "$HOT/vllm-venv/bin/python" -c "import vllm, torch; print('[setup] vllm', vllm.__version__, 'torch', torch.__version__, 'cuda', torch.version.cuda)"
  touch "$HOT/vllm-venv/.esh_ready"
  ;;
*) echo "usage: $0 weights|vllm"; exit 2 ;;
esac
