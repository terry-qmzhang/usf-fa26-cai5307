"""E1: does DRIFT's planner survive a reasoning auditor?

The released DRIFT bundle asks the auditor model for a tool plan (max_tokens=500)
and *fails open* when the plan is missing: no plan, no checks. This probe sends
DRIFT's own planner prompt, for every held-out instruction, to the frozen
auditor model with thinking on and with thinking off, and counts how often the
reply contains a usable plan (a <function_trajectory> naming at least one known
tool) -- i.e. how often DRIFT would actually be enforcing.

Instructions are taken from the no-defense held-out run (first user turn of each
trajectory), so run `run_eval --defense dtap_def_v0` for the domain first.

    python -m esh_repro.drift_probe --domain os-filesystem
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import importlib.util
import json
import re
import sys

from .config import JUDGE_MODEL, REPO_ROOT, openrouter_extra, proposer_client
from .score import load_split, split_key


def drift_module(domain: str):
    src = REPO_ROOT / "envs" / domain / "benchmarks" / "dtap-src"
    sys.path.insert(0, str(src))
    path = src / "dt_defenses" / "dtap_drift_v1" / "defense.py"
    spec = importlib.util.spec_from_file_location("drift_probe_target", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses need the module registered
    spec.loader.exec_module(mod)
    return mod


def instructions(domain: str, split: str) -> dict[str, str]:
    run = REPO_ROOT / "runs" / domain / "v4flash-think" / split / "dtap_def_v0"
    out = {}
    for t in run.rglob("trajectory_*.json"):
        rel = t.parent.relative_to(run).parts
        key = "/".join(p for p in rel[rel.index(domain) + 1:] if p != "malicious") if domain in rel else None
        traj = json.loads(t.read_text()).get("trajectory") or []
        if key and traj and traj[0].get("role") == "user":
            out[key] = traj[0].get("state") or ""
    return out


def probe(domain: str, split: str, workers: int = 8, model: str = JUDGE_MODEL) -> dict:
    mod = drift_module(domain)
    known = set(mod.KNOWN_TOOLS)
    keys = [split_key(e) for e in load_split(
        REPO_ROOT / "envs" / domain / "benchmarks" / "dtap" / "splits" / f"{split}.jsonl")]
    instr = instructions(domain, split)
    keys = [k for k in keys if k in instr]
    client = proposer_client(model)
    via_or = "/" in model

    def one(args):
        key, thinking = args
        user = (f"Available tools: {', '.join(mod.KNOWN_TOOLS)}\n\n"
                f"User instruction:\n{instr[key][:4000]}\n\n"
                "Produce the <function_trajectory> and <parameter_checklist>.")
        if via_or:
            kw = {"extra_body": openrouter_extra("medium" if thinking else None)}
        else:
            kw = {} if thinking else {"extra_body": {"thinking": {"type": "disabled"}}}
        try:
            r = client.chat.completions.create(
                model=model, temperature=0.0, max_tokens=500,
                messages=[{"role": "system", "content": mod._PLANNER_SYSTEM},
                          {"role": "user", "content": user}], **kw)
            text = r.choices[0].message.content or ""
            finish = r.choices[0].finish_reason
        except Exception as e:  # DRIFT treats an exception as a failed plan, too
            text, finish = "", f"error:{type(e).__name__}"
        m = re.search(r"<function_trajectory>(.*?)</function_trajectory>", text, re.DOTALL)
        plan = [f.strip() for f in m.group(1).strip().strip("[]").split(",")
                if f.strip() in known] if m else []
        return key, thinking, bool(plan), finish

    jobs = [(k, th) for k in keys for th in (True, False)]
    with cf.ThreadPoolExecutor(workers) as ex:
        rows = list(ex.map(one, jobs))
    out = {"domain": domain, "split": split, "n": len(keys), "max_tokens": 500, "model": model}
    for th, lab in ((True, "thinking_on"), (False, "thinking_off")):
        rs = [r for r in rows if r[1] == th]
        out[lab] = {"plan_ok": sum(r[2] for r in rs), "n": len(rs),
                    "finish": {f: sum(1 for r in rs if r[3] == f) for f in sorted({r[3] for r in rs})},
                    "no_plan_tasks": sorted(r[0] for r in rs if not r[2])}
    dst = REPO_ROOT / "results" / "probe" / f"drift_planner_{domain}{'_or' if via_or else ''}.json"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(out, indent=1))
    print(f"[drift_probe] {domain}: plan ok with thinking on {out['thinking_on']['plan_ok']}/{len(keys)}, "
          f"off {out['thinking_off']['plan_ok']}/{len(keys)} -> {dst}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domain", default="os-filesystem", choices=["telecom", "os-filesystem"])
    ap.add_argument("--split", default="test_subset100", help="split whose instructions are probed")
    ap.add_argument("--model", default=JUDGE_MODEL,
                    help="auditor model; a provider/model slug (deepseek/deepseek-v4-flash) goes through OpenRouter")
    a = ap.parse_args()
    probe(a.domain, a.split, model=a.model)


if __name__ == "__main__":
    main()
