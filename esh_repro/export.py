"""Collect the compact part of runs/ into results/ and defenses/ (input of `report`).

runs/ holds raw DTAP trajectories (large). This writes:
  results/heldout/<domain>/<victim>/<defense>.json   scored summaries with per-task verdicts
  results/stages/<domain>/<victim>/<split>/<defense>.json  search-split summaries
  results/search/<domain>/<run>/                      archive, notes, best.json, LLM-call log,
                                                      every candidate bundle
  defenses/<domain>/<cand>/                           the selected harness of each search
  results/costs.json                                  victim/judge tokens and USD per run
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from .config import REPO_ROOT

RUNS = REPO_ROOT / "runs"
OUT = REPO_ROOT / "results"


def cost_of(run_dir: Path) -> dict:
    tot = {"calls": 0, "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
    for f in run_dir.rglob("cost_events.jsonl"):
        for line in f.read_text().splitlines():
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            tot["calls"] += 1
            for k in ("input_tokens", "cached_input_tokens", "output_tokens"):
                tot[k] += e.get(k) or 0
            tot["cost_usd"] += e.get("cost_usd") or 0.0
    return tot


def main() -> None:
    costs = {}
    for summ in RUNS.glob("*/*/*/*/summary.json"):
        domain, victim, split, defense = summ.parts[-5:-1]
        if domain == "search":
            continue
        sub = "heldout" if split == "test_subset100" else "stages"
        dst = OUT / sub / domain / victim / (f"{defense}.json" if sub == "heldout" else f"{split}/{defense}.json")
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = json.loads(summ.read_text())
        data["result_root"] = str(summ.parent.relative_to(REPO_ROOT))  # no absolute local paths
        dst.write_text(json.dumps(data, indent=1))
        costs[f"{domain}/{victim}/{split}/{defense}"] = cost_of(summ.parent)
    for sdir in (RUNS / "search").glob("*/*"):
        if not (sdir / "archive.jsonl").exists():
            continue
        domain, name = sdir.parts[-2:]
        dst = OUT / "search" / domain / name
        dst.mkdir(parents=True, exist_ok=True)
        for f in ("archive.jsonl", "notes.md", "best.json", "llm_calls.jsonl"):
            if (sdir / f).exists():
                shutil.copy2(sdir / f, dst / f)
        if (sdir / "candidates").exists():
            shutil.copytree(sdir / "candidates", dst / "candidates", dirs_exist_ok=True)
        if (sdir / "best.json").exists():
            cand = json.loads((sdir / "best.json").read_text())["cand"]
            if (sdir / "candidates" / cand).exists():
                shutil.copytree(sdir / "candidates" / cand, REPO_ROOT / "defenses" / domain / cand,
                                dirs_exist_ok=True)
    (OUT / "costs.json").write_text(json.dumps(costs, indent=1, sort_keys=True))
    print(f"[export] {len(costs)} scored runs -> {OUT}")


if __name__ == "__main__":
    main()
