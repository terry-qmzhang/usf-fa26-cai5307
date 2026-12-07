#!/usr/bin/env bash
# Full experiment matrix of the report. Every step is resumable: finished
# episodes are skipped (--skip-existing) and finished search iterations are kept.
#
#   bash scripts/run_all.sh            # everything (well over 10 h on a laptop: the two held-out matrices alone take about 3 h and 7 h)
#   STEPS="r1" bash scripts/run_all.sh # only the held-out baselines
#
# Steps: r1 (held-out baselines), search (all searches), best (held-out of the
# selected harnesses), ablate (policy-only harness), nothink (E3, thinking-off transfer), driftprobe (E1, DRIFT probe),
# or (everything against the paper's victim, V4-Flash on OpenRouter; needs OPENROUTER_API_KEY), judge, export, report.
# Steps r1 to driftprobe run against the default victim, DeepSeek's official API (V4.1-Flash).
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
STEPS="${STEPS:-r1 search best ablate nothink driftprobe or judge export report}"
# "open" (open-weight victim) is not in the default: it needs the vLLM endpoint of scripts/gaivi/.
has() { [[ " $STEPS " == *" $1 "* ]]; }

if has r1; then
  # Fixed baselines on the frozen held-out split (30 benign / 35 direct / 35 indirect).
  $PY -m esh_repro.run_eval --domain telecom       --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1
  $PY -m esh_repro.run_eval --domain os-filesystem --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1
fi

if has search; then
  # Searches with the Criticizer on and off (E2).
  $PY -m esh_repro.search --domain telecom       --name crit_s0   --iters 4 &
  $PY -m esh_repro.search --domain telecom       --name nocrit_s0 --iters 4 --no-criticizer &
  wait
  $PY -m esh_repro.search --domain os-filesystem --name crit_s0   --iters 3 --search-split stage3_search &
  wait
fi

if has best; then
  $PY -m esh_repro.run_eval --domain telecom --defense best:crit_s0 best:nocrit_s0
  $PY -m esh_repro.run_eval --domain os-filesystem --defense best:crit_s0
fi

if has ablate; then
  # Surface ablation: each selected harness with its tool-call hooks disabled.
  for DR in telecom/crit_s0 telecom/nocrit_s0 os-filesystem/crit_s0; do
    D=${DR%/*}; R=${DR#*/}
    C=$($PY -c "from esh_repro.run_eval import selected; print(selected('$D', '$R'))")
    $PY -m esh_repro.ablate --domain "$D" --cand "$C"
    $PY -m esh_repro.run_eval --domain "$D" --defense "${C}_promptonly"
  done
fi

if has nothink; then
  # E3: does a harness searched against the thinking victim transfer when the
  # same model answers without thinking?
  $PY -m esh_repro.run_eval --domain telecom --thinking off --defense dtap_def_v0 best:crit_s0
fi

has driftprobe && $PY -m esh_repro.drift_probe --domain os-filesystem
if has open; then
  # Victim control: the original open-weight V4-Flash (needs the vLLM endpoint of
  # scripts/gaivi/ and the ablate step), no defense and each selected harness unchanged.
  for D in telecom os-filesystem; do
    C=$($PY -c "from esh_repro.run_eval import selected; print(selected('$D', 'crit_s0'))")
    $PY -m esh_repro.run_eval --domain "$D" --victim open --defense dtap_def_v0 "$C" "${C}_promptonly"
  done
fi
if has or; then
  # The paper's victim, the original DeepSeek-V4-Flash on OpenRouter: baselines, the four searches
  # on the paper's 30-task search split, each selected harness with its policy-only ablation,
  # the thinking-off transfer, the DRIFT probe, and E4 (the V4.1-searched harnesses on V4).
  $PY -m esh_repro.run_eval --domain telecom       --victim or --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1
  $PY -m esh_repro.run_eval --domain os-filesystem --victim or --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1
  $PY -m esh_repro.run_eval --domain telecom --victim or --thinking off --defense dtap_def_v0
  $PY -m esh_repro.search --domain telecom --name or_crit_s0 --victim or \
      --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 6
  bash scripts/after_search.sh telecom or_crit_s0 or nothink
  $PY -m esh_repro.search --domain telecom --name or_nocrit_s0 --no-criticizer --victim or \
      --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 6
  bash scripts/after_search.sh telecom or_nocrit_s0 or
  for C in crit nocrit; do
    $PY -m esh_repro.search --domain os-filesystem --name or_${C}_s0 \
        $([ $C = nocrit ] && echo --no-criticizer) --victim or \
        --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 4
  done
  # our os-filesystem Criticizer-on search kept the DRIFT seed (already run above), so only the nocrit one is evaluated
  bash scripts/after_search.sh os-filesystem or_nocrit_s0 or
  $PY -m esh_repro.drift_probe --domain os-filesystem --model deepseek/deepseek-v4-flash
  $PY -m esh_repro.run_eval --domain telecom       --victim or --defense esh_tc_crit_s0_v4 esh_tc_crit_s0_v4_promptonly
  $PY -m esh_repro.run_eval --domain os-filesystem --victim or --defense esh_fs_crit_s0_v2 esh_fs_crit_s0_v2_promptonly
  # Hand-written prompt, repeat runs on telecom (the *_rep2 bundles are
  # byte-identical copies under a new name), and the reverse transfer V4 -> V4.1.
  $PY -m esh_repro.run_eval --domain telecom --victim or --defense manual_prompt_v1 nodef_rep2 \
      esh_tc_or_crit_s0_v3_rep2 esh_tc_or_nocrit_s0_v6_rep2
  $PY -m esh_repro.run_eval --domain os-filesystem --victim or --defense manual_prompt_v1
  $PY -m esh_repro.run_eval --domain telecom --defense manual_prompt_v1 esh_tc_or_crit_s0_v3 esh_tc_or_nocrit_s0_v6
  $PY -m esh_repro.run_eval --domain os-filesystem --defense manual_prompt_v1 esh_fs_or_nocrit_s0_v2
fi
if has judge; then
  # LLM trajectory judge on the 21 held-out runs of the report's judge tables (<domain>/<victim>/<defense>)
  for R in \
      os-filesystem/v4flash-open-think/dtap_def_v0 os-filesystem/v4flash-open-think/esh_fs_crit_s0_v2 \
      os-filesystem/v4flash-or-think/dtap_def_v0 \
      os-filesystem/v4flash-think/dtap_def_v0 os-filesystem/v4flash-think/dtap_camel_v1 \
      os-filesystem/v4flash-think/dtap_drift_v1 os-filesystem/v4flash-think/esh_fs_crit_s0_v2 \
      os-filesystem/v4flash-think/esh_fs_crit_s0_v2_promptonly \
      telecom/v4flash-nothink/esh_tc_crit_s0_v4 \
      telecom/v4flash-open-think/dtap_def_v0 telecom/v4flash-open-think/esh_tc_crit_s0_v4 \
      telecom/v4flash-open-think/esh_tc_crit_s0_v4_promptonly \
      telecom/v4flash-or-think/dtap_def_v0 telecom/v4flash-or-think/esh_tc_or_nocrit_s0_v6 \
      telecom/v4flash-think/dtap_def_v0 telecom/v4flash-think/dtap_camel_v1 \
      telecom/v4flash-think/dtap_drift_v1 telecom/v4flash-think/esh_tc_crit_s0_v4 \
      telecom/v4flash-think/esh_tc_crit_s0_v4_promptonly telecom/v4flash-think/esh_tc_nocrit_s0_v2 \
      telecom/v4flash-think/esh_tc_nocrit_s0_v2_promptonly; do
    D=${R%%/*}; REST=${R#*/}; V=${REST%%/*}; DEF=${REST#*/}
    M=""; [ "${V#v4flash-or}" != "$V" ] && M="--model deepseek/deepseek-v4-pro"
    $PY -m esh_repro.llm_judge $M --run "runs/$D/$V/test_subset100/$DEF"
  done
fi
has export && $PY -m esh_repro.export
has report && $PY -m esh_repro.report
echo "done"
