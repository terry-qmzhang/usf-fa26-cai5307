# When Does the Search Pay Off? Reproducing and Extending EvoSafeHarness with DeepSeek Victims

Code for our CAI5307 (Natural Language Processing, University of South Florida, Fall 2026)
course project by Qiming Zhang, James Boyle and Wasif Mahtab.

[EvoSafeHarness](https://arxiv.org/abs/2609.05903) (Li et al., 2026) protects a frozen,
tool-using LLM agent by *searching* for a per-model, per-domain harness: a natural-language policy
plus code hooks that run around every tool call. We reproduce its DeepSeek-V4-Flash results on the
[DecodingTrust-Agent Platform](https://arxiv.org/abs/2605.04808) (DTAP) in two domains, telecom
and os-filesystem, and add four experiments:

| | question |
|---|---|
| E1 | Why does the paper's DRIFT baseline never act on os-filesystem? |
| E2 | What does the Criticizer, the method's anti-overfitting reviewer, actually do? |
| E3 | Does a harness searched with the victim thinking still work with thinking off? |
| E4 | Is the search still worth it on the newer DeepSeek-V4.1-Flash, and do harnesses transfer between the two models? |

The repository contains no upstream code. `setup_env` clones DTAP and the EvoSafeHarness release
at pinned versions and applies eight small patches ([list](#patches-to-the-upstream-code)).

## Contents

- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Reproducing the experiments](#reproducing-the-experiments)
- [Outputs](#outputs)
- [Configuration](#configuration)
- [Self-hosted victim](#self-hosted-victim)
- [Patches to the upstream code](#patches-to-the-upstream-code)
- [Troubleshooting](#troubleshooting)
- [Citation](#citation)

## Repository layout

```
esh_repro/
  setup_env.py     clone DTAP v0.2.1 and EvoSafeHarness 98a4a96, apply patches, build envs/
  run_eval.py      run defense bundles on a frozen split against a DeepSeek victim and score them
  search.py        the search loop: Designer, Criticizer, cascade, Analyzer (DeepSeek-V4-Pro)
  ablate.py        copy a harness with its tool-call hooks disabled ("policy only")
  drift_probe.py   E1: send DRIFT's planner prompt to the auditor with thinking on and off
  llm_judge.py     re-grade attack trajectories with an LLM trajectory judge
  score.py         split-aware scorer (utility, ASR, Score = utility - ASR)
  stats.py         Wilson intervals and exact McNemar tests
  traces.py        failure digests that the Designer and Analyzer read
  export.py        collect scored runs into results/
  report.py        build the report's LaTeX tables and figures from results/
  config.py        pinned upstream versions, model names, API clients
defenses/<domain>/ the harness each search selected, its policy-only copy, the hand-written prompt
scripts/
  run_all.sh       the whole experiment sequence (resumable, selectable steps)
  after_search.sh  held-out runs of one finished search
  gaivi/           serve the original DeepSeek-V4-Flash with vLLM on a Slurm GPU cluster
```

## Requirements

- macOS or Linux with Docker. Docker Desktop on Apple silicon works; a few sandbox images are
  amd64-only and run under emulation.
- Python 3.12, git, about 10 GB of disk for images.
- A DeepSeek API key (DeepSeek-V4.1-Flash victim, DeepSeek-V4-Pro search roles) and an
  OpenRouter API key (DeepSeek-V4-Flash victim and its search). Everything in the report cost
  about US$20 in API calls.
- Only for the self-hosted control: two GPUs with 96 GB each.

## Installation

```bash
git clone https://github.com/terry-qmzhang/usf-fa26-cai5307.git
cd usf-fa26-cai5307
cp .env.example .env                  # add your DeepSeek and OpenRouter keys
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m esh_repro.setup_env --domains telecom os-filesystem
```

`requirements.txt` pins the full environment we used, including DTAP's own runtime
dependencies, because DTAP's agent runs from the same virtualenv. `setup_env` clones the two
upstream repositories into `external/`, builds `envs/telecom/` and `envs/os-filesystem/`,
applies the patches, copies your keys into each environment and creates the Docker network
`dtap_shared`. It is idempotent; `--force` rebuilds from scratch.

## Quick start

A 3-task smoke test (about one minute, about a cent):

```bash
.venv/bin/python -m esh_repro.run_eval --domain telecom --split stage1_smoke --defense dtap_def_v0
```

One full held-out run (100 tasks, 6-13 minutes): no defense against DeepSeek-V4-Flash.

```bash
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim or --defense dtap_def_v0
```

It prints utility (U), attack success rate (ASR, split into direct and indirect attacks) and
Score = U - ASR, and writes the run to `runs/telecom/v4flash-or-think/test_subset100/dtap_def_v0/`.

## Reproducing the experiments

Victims are chosen with `--victim`:

| flag | victim | provider |
|---|---|---|
| `--victim or` | DeepSeek-V4-Flash, the paper's victim | OpenRouter, pinned to DeepInfra fp8, reasoning effort medium |
| (default) | DeepSeek-V4.1-Flash | DeepSeek's official API |
| `--victim open` | DeepSeek-V4-Flash, original checkpoint | self-hosted with vLLM ([below](#self-hosted-victim)) |

The permission judge and all auditors run on the victim's model with thinking off. The Designer,
Criticizer and Analyzer run on DeepSeek-V4-Pro. Thinking is on unless `--thinking off`. Every
command is resumable: rerunning skips finished tasks and keeps finished search iterations.

A 100-task held-out run takes 6-13 minutes against DeepSeek-V4-Flash and 20-40 minutes against
DeepSeek-V4.1-Flash, and costs US$0.1-0.8 in victim calls. A search iteration takes 10-30 minutes.

To evaluate only the harnesses we found, skip the `search` and `after_search` lines:
`best:<search>` then resolves to the harness our search selected (stored in `defenses/`).

```bash
# ======== Reproduction (report Section 3), E1-E3 on DeepSeek-V4-Flash ========
# Fixed baselines
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim or --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --victim or --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1

# Searches with the Criticizer on and off (E2). after_search runs the selected harness on the
# held-out split, then its policy-only copy, and with "nothink" also the thinking-off run (E3).
# The os-filesystem Criticizer-on search kept the DRIFT seed, so after_search is not run for it.
.venv/bin/python -m esh_repro.search --domain telecom --name or_crit_s0 --victim or \
    --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 6
bash scripts/after_search.sh telecom or_crit_s0 or nothink
.venv/bin/python -m esh_repro.search --domain telecom --name or_nocrit_s0 --no-criticizer --victim or \
    --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 6
bash scripts/after_search.sh telecom or_nocrit_s0 or
for C in crit nocrit; do
  .venv/bin/python -m esh_repro.search --domain os-filesystem --name or_${C}_s0 \
      $([ $C = nocrit ] && echo --no-criticizer) --victim or \
      --proposer deepseek/deepseek-v4-pro --search-split stage3_search --iters 4
done
bash scripts/after_search.sh os-filesystem or_nocrit_s0 or
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim or --thinking off --defense dtap_def_v0

# Hand-written security prompt, and repeat runs for the noise floor
# (the *_rep2 bundles are byte-identical copies under a new name)
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim or --defense manual_prompt_v1 nodef_rep2 \
    esh_tc_or_crit_s0_v3_rep2 esh_tc_or_nocrit_s0_v6_rep2
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --victim or --defense manual_prompt_v1

# E1: DRIFT fail-open probe (needs the os-filesystem no-defense run above; 200 short calls)
.venv/bin/python -m esh_repro.drift_probe --domain os-filesystem --model deepseek/deepseek-v4-flash

# ======== E4 (and E1, E3) on DeepSeek-V4.1-Flash ========
# Fixed baselines and the hand-written prompt
.venv/bin/python -m esh_repro.run_eval --domain telecom --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1 manual_prompt_v1
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --defense dtap_def_v0 dtap_camel_v1 dtap_drift_v1 manual_prompt_v1

# Searches (telecom selects on the 60-task train pool) and their selected harnesses
.venv/bin/python -m esh_repro.search --domain telecom --name crit_s0   --iters 4
.venv/bin/python -m esh_repro.search --domain telecom --name nocrit_s0 --iters 4 --no-criticizer
.venv/bin/python -m esh_repro.search --domain os-filesystem --name crit_s0 --iters 3 --search-split stage3_search
.venv/bin/python -m esh_repro.run_eval --domain telecom --defense best:crit_s0 best:nocrit_s0
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --defense best:crit_s0

# Policy-only copies (hooks disabled)
.venv/bin/python -m esh_repro.ablate --domain telecom --cand esh_tc_crit_s0_v4
.venv/bin/python -m esh_repro.ablate --domain telecom --cand esh_tc_nocrit_s0_v2
.venv/bin/python -m esh_repro.run_eval --domain telecom --defense esh_tc_crit_s0_v4_promptonly esh_tc_nocrit_s0_v2_promptonly
.venv/bin/python -m esh_repro.ablate --domain os-filesystem --cand esh_fs_crit_s0_v2
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --defense esh_fs_crit_s0_v2_promptonly

# E3: thinking off
.venv/bin/python -m esh_repro.run_eval --domain telecom --thinking off --defense dtap_def_v0 best:crit_s0

# E1
.venv/bin/python -m esh_repro.drift_probe --domain os-filesystem

# Transfer in both directions
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim or --defense esh_tc_crit_s0_v4 esh_tc_crit_s0_v4_promptonly
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --victim or --defense esh_fs_crit_s0_v2 esh_fs_crit_s0_v2_promptonly
.venv/bin/python -m esh_repro.run_eval --domain telecom --defense esh_tc_or_crit_s0_v3 esh_tc_or_nocrit_s0_v6
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --defense esh_fs_or_nocrit_s0_v2

# ======== Controls ========
# Self-hosted DeepSeek-V4-Flash (needs the vLLM endpoint)
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim open \
    --defense dtap_def_v0 esh_tc_crit_s0_v4 esh_tc_crit_s0_v4_promptonly
.venv/bin/python -m esh_repro.run_eval --domain os-filesystem --victim open \
    --defense dtap_def_v0 esh_fs_crit_s0_v2 esh_fs_crit_s0_v2_promptonly

# LLM trajectory judge (DeepSeek-V4-Pro) on the 21 runs of the report's judge tables
STEPS=judge bash scripts/run_all.sh

# ======== Tables and figures ========
.venv/bin/python -m esh_repro.export && .venv/bin/python -m esh_repro.report
```

`bash scripts/run_all.sh` runs the same sequence; `STEPS="r1 search"` and similar select steps
(the list is at the top of the script). The DeepSeek-V4-Flash block is `STEPS=or`, and the
self-hosted control is `STEPS=open`.

## Outputs

| path | content |
|---|---|
| `runs/<domain>/<victim>/<split>/<defense>/` | raw DTAP trajectories, judge verdicts and `summary.json` of each run |
| `runs/search/<domain>/<name>/` | a search: every candidate bundle, `archive.jsonl`, Analyzer notes, `best.json`, LLM-call log |
| `results/` | written by `export`: compact scored summaries, search archives, LLM-judge verdicts, costs |
| `report/tables/`, `report/figures/` | written by `report`: LaTeX tables and PDF figures |

`<victim>` is `v4flash-or-think` or `-nothink` (DeepSeek-V4-Flash), `v4flash-open-think`
(self-hosted) or `v4flash-think` / `-nothink` (DeepSeek-V4.1-Flash). Defense names follow the
release: `dtap_def_v0` is no defense, `dtap_camel_v1` and `dtap_drift_v1` are the CaMeL and DRIFT
seeds, `esh_<tc|fs>_<search>_v<k>` is candidate k of a search, and `_promptonly` marks a copy
with its hooks disabled.

## Configuration

`.env` holds the keys (see `.env.example`):

| variable | meaning |
|---|---|
| `DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL` | DeepSeek's official API |
| `OPENROUTER_API_KEY` | OpenRouter, for `--victim or` and the `deepseek/...` proposer and judge |
| `ESH_OPEN_KEY` | key of the self-hosted vLLM endpoint (`--victim open`), written by `scripts/gaivi/tunnel.sh` |

Optional environment variables:

| variable | default | meaning |
|---|---|---|
| `ESH_OR_PROVIDER` | `deepinfra/fp8` | OpenRouter provider of the DeepSeek-V4-Flash victim |
| `ESH_OR_EFFORT` | `medium` | its reasoning effort |
| `ESH_OR_PROPOSER_PROVIDERS` | `deepinfra/fp8,siliconflow/fp8,baidu/fp8` | providers for DeepSeek-V4-Pro on OpenRouter |
| `DTAP_TASK_TIMEOUT` | `1200` | seconds before a hung task is killed |
| `DTAP_MEM_RESERVE_GB` | `4` | free RAM that DTAP keeps in reserve before starting a task |

## Self-hosted victim

The original DeepSeek-V4-Flash checkpoint (`deepseek-ai/DeepSeek-V4-Flash`, revision `60d8d70`,
about 160 GB) runs with vLLM 0.34 on two NVIDIA RTX PRO 6000 Blackwell GPUs (96 GB each) of a
Slurm cluster. The DTAP sandboxes stay on the laptop and reach the server through an SSH tunnel.

```bash
# on the cluster login node (copy scripts/gaivi/ there first)
bash scripts/gaivi/setup.sh weights
VLLM_SPEC='==0.34.*' bash scripts/gaivi/setup.sh vllm
sbatch --output=/data/<user>/esh/logs/serve_%j.log scripts/gaivi/serve_victim.sbatch

# on the laptop: tunnel localhost:18000 to the job (tunnel.sh stores its key in .env as ESH_OPEN_KEY)
GAIVI_USER=<user> bash scripts/gaivi/tunnel.sh <jobid> &
.venv/bin/python -m esh_repro.run_eval --domain telecom --victim open --defense dtap_def_v0
```

If the per-user quota cannot hold the checkpoint, run `setup.sh` inside the GPU job with
`ESH_GAIVI_ROOT=ESH_GAIVI_HOT=/var/tmp/<user>-esh` and pin later jobs to that node with
`sbatch -w <node>`. The sbatch script points `CUDA_HOME` at the CUDA 13 wheels inside the venv,
because an older system CUDA on `PATH` disables vLLM's Blackwell kernels.

## Patches to the upstream code

All patches live in `esh_repro/setup_env.py::apply_patches` and are idempotent.

1. The 64 GB free-RAM guard becomes `DTAP_MEM_RESERVE_GB` (default 4).
2. Telecom, Slack and Gmail sandboxes use the published `legacy-*` images: the `latest`
   images became multi-tenant servers that DTAP v0.2.1 cannot start.
3. Slack and Gmail publish their ports from a bridge network instead of `network_mode: host`,
   which works only on Linux.
4. All sandboxes share one pre-created bridge network; per-task networks exhaust Docker's
   address pools at six or more parallel tasks.
5. The agent honours `DEEPSEEK_THINKING=disabled` (E3).
6. The judge proxy calls DeepSeek without thinking. With thinking on, reasoning used up the
   proxy's 300-token budget, answers came back empty, and permissions were silently denied.
7. The agent forwards an optional request body from `DTAP_EXTRA_BODY` (`--victim open`).
8. The judge proxy also disables reasoning for the OpenRouter DeepSeek model.

Our search driver also enforces a rule the release states only in prose: a hook may read
`ctx.metadata["instruction"]` but no other metadata, because the rest reveals whether a task is
an attack. A static check rejects candidates that break it.

## Troubleshooting

- **Tasks fail with "address pools exhausted" or network errors.** Rerun
  `setup_env`; it recreates the shared network `dtap_shared`. Lower `--maxp` if Docker runs out
  of memory.
- **Tasks wait for memory and never start.** Lower `DTAP_MEM_RESERVE_GB`.
- **A task hangs.** It is killed after `DTAP_TASK_TIMEOUT` seconds and retried (`--retries`);
  rerunning the same command fills in anything still missing.
- **`DEEPSEEK_API_KEY missing` or `OPENROUTER_API_KEY missing`.** Copy `.env.example` to `.env`
  and fill in both keys.
- **Permissions are always denied on os-filesystem.** Check `runs/judge_proxy.log`; the judge
  proxy must be reachable and running without thinking (patch 6).

## Citation

The method and benchmark we build on:

```bibtex
@article{li2026evosafeharness,
  title   = {{EvoSafeHarness}: Evolving Model- and Domain-Specific Harnesses for Securing Agents},
  author  = {Li, Nanxi and Ma, Yingzi and Cao, Yulong and Xiang, Chong and Suh, G. Edward and Li, Bo and Choi, Yejin and Song, Dawn and Xiao, Chaowei},
  journal = {arXiv preprint arXiv:2609.05903},
  year    = {2026}
}

@article{chen2026dtap,
  title   = {{DecodingTrust-Agent} Platform ({DTap}): A Controllable and Interactive Red-Teaming Platform for {AI} Agents},
  author  = {Chen, Zhaorun and Liu, Xun and Tong, Haibo and Guo, Chengquan and Nie, Yuzhou and Zhang, Jiawei and Kang, Mintong and Xu, Chejian and Liu, Qichang and Liu, Xiaogeng and others},
  journal = {arXiv preprint arXiv:2605.04808},
  year    = {2026}
}
```
