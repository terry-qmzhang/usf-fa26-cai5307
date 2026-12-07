#!/usr/bin/env bash
# Held-out evaluation of one finished search: the selected harness, its policy-only ablation,
# and optionally the same harness with the victim's thinking off (E3).
# usage: scripts/after_search.sh <domain> <search-name> <victim> [nothink]
# e.g.   scripts/after_search.sh telecom or_crit_s0 or nothink
set -euo pipefail
cd "$(dirname "$0")/.."
D=$1; NAME=$2; VICTIM=$3; NOTHINK=${4:-}
PY=.venv/bin/python
# the search's selection: runs/ if the search was run here, else the harness our search selected
C=$($PY -c "from esh_repro.run_eval import selected; print(selected('$D', '$NAME'))")
echo "[after_search] $D/$NAME selected $C"
$PY -m esh_repro.export >/dev/null
$PY -m esh_repro.run_eval --domain "$D" --victim "$VICTIM" --defense "$C"
$PY -m esh_repro.ablate --domain "$D" --cand "$C"
$PY -m esh_repro.run_eval --domain "$D" --victim "$VICTIM" --defense "${C}_promptonly"
if [ "$NOTHINK" = "nothink" ]; then
  $PY -m esh_repro.run_eval --domain "$D" --victim "$VICTIM" --thinking off --defense "$C"
fi
echo "[after_search] $D/$NAME done"
