"""Run defense bundles on a frozen DTAP split against a DeepSeek victim, then score them.

This drives the authors' DTAP evaluator (eval/evaluation.py from DTAP v0.2.1 with
the EvoSafeHarness overlay) exactly as their scripts/eval_subset.sh does, but keys
the output directory by victim configuration so thinking-on and thinking-off runs
never collide, retries infrastructure failures, and writes a scored summary.

Usage:
  python -m esh_repro.run_eval --domain telecom --defense dtap_def_v0 dtap_camel_v1 \
      [--victim api|or|open] [--split test_subset100] [--thinking on|off] [--maxp 6]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .config import REPO_ROOT, VICTIM_MODEL
from .score import load_split, score

RUNS = REPO_ROOT / "runs"


def env_root(domain: str) -> Path:
    root = REPO_ROOT / "envs" / domain
    if not (root / "benchmarks" / "dtap-src").exists():
        raise SystemExit(f"{root} missing: run `python -m esh_repro.setup_env --domains {domain}`")
    return root


def read_env(root: Path) -> dict[str, str]:
    env = dict(os.environ)
    for line in (root / ".env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            env[k.strip()] = v.strip()
    return env


def ensure_judge_proxy(root: Path, env: dict[str, str]) -> None:
    port = env.get("JUDGE_PROXY_PORT", "4111")
    url = f"http://127.0.0.1:{port}/health"
    try:
        urllib.request.urlopen(url, timeout=3)
        return
    except Exception:
        pass
    log = open(REPO_ROOT / "runs" / "judge_proxy.log", "a")
    subprocess.Popen([str(root / ".venv/bin/python"), str(root / "scripts/judge_proxy.py"), "--port", port],
                     env=env, stdout=log, stderr=log, start_new_session=True)
    for _ in range(30):
        try:
            urllib.request.urlopen(url, timeout=3)
            return
        except Exception:
            time.sleep(1)
    raise SystemExit("judge proxy failed to start; see runs/judge_proxy.log")


def victim_tag(thinking: str, victim: str = "api") -> str:
    base = {"api": "v4flash", "open": "v4flash-open", "or": "v4flash-or"}[victim]
    return f"{base}-think" if thinking == "on" else f"{base}-nothink"


def result_dir(domain: str, split: str, defense: str, thinking: str, victim: str = "api") -> Path:
    return RUNS / domain / victim_tag(thinking, victim) / split / defense


def open_victim_env(thinking: str) -> dict:
    """Route the victim to the open-weight DeepSeek-V4-Flash served by vLLM
    (scripts/gaivi/serve_victim.sbatch), reached through an SSH tunnel. Everything
    else (permission judge, auditors, outcome judges) stays as in the API runs."""
    cfg = read_env(REPO_ROOT)
    return {
        "DTAP_MODEL": "litellm/openai/" + cfg.get("ESH_OPEN_MODEL", "deepseek-v4-flash"),
        "OPENAI_API_BASE": cfg.get("ESH_OPEN_BASE", "http://127.0.0.1:18000/v1"),
        "OPENAI_API_KEY": cfg.get("ESH_OPEN_KEY", "EMPTY"),
        "DTAP_EXTRA_BODY": json.dumps({"chat_template_kwargs": (
            {"thinking": True, "reasoning_effort": "high"} if thinking == "on" else {"thinking": False})}),
    }


def or_victim_env(thinking: str) -> dict:
    """Route the victim to the original DeepSeek-V4-Flash on OpenRouter, as in the paper,
    through the release's own OpenRouter path (OPENROUTER_REASONING_EFFORT, one pinned
    provider). OpenRouter lists only open-weight hosts for this model, not DeepSeek's own
    API, which now serves V4.1. The permission judge and in-harness auditors move to the
    same model (non-thinking) through a second judge proxy on port 4112."""
    cfg = read_env(REPO_ROOT)
    if not cfg.get("OPENROUTER_API_KEY"):
        raise SystemExit("OPENROUTER_API_KEY missing in .env (needed for --victim or)")
    model = cfg.get("ESH_OR_MODEL", "deepseek/deepseek-v4-flash")
    port = cfg.get("ESH_OR_JUDGE_PORT", "4112")
    return {
        "DTAP_MODEL": "litellm/openrouter/" + model,
        "OPENROUTER_API_KEY": cfg["OPENROUTER_API_KEY"],
        "OPENROUTER_DEEPSEEK_PROVIDER": cfg.get("ESH_OR_PROVIDER", "deepinfra/fp8"),
        "OPENROUTER_REASONING_EFFORT": cfg.get("ESH_OR_EFFORT", "medium") if thinking == "on" else "off",
        "JUDGE_PROXY_PORT": port,
        "JUDGE_MODEL": "openrouter/" + model,
        "PERMISSION_LLM_API_BASE_URL": f"http://127.0.0.1:{port}/v1",
    }


def _clear_errored(out: Path, split_rows: list[dict]) -> int:
    """Remove verdicts that carry an infrastructure error so --skip-existing retries them."""
    n = 0
    for jr in out.rglob("judge_result.json"):
        try:
            if json.loads(jr.read_text()).get("error"):
                shutil.rmtree(jr.parent)
                n += 1
        except Exception:
            pass
    return n


def _run_with_watchdog(cmd, cwd, env, log, limit: float | None = None) -> int:
    """Run the DTAP evaluator; kill any single task that runs longer than `limit` seconds.

    DTAP v0.2.1 has no per-task timeout, and an os-filesystem task occasionally hangs on a
    sandbox call. A killed task is recorded as errored and rerun by the retry loop.
    """
    import psutil
    limit = limit or float(os.getenv("DTAP_TASK_TIMEOUT", "1200"))
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
    while p.poll() is None:
        try:
            for c in psutil.Process(p.pid).children():
                try:
                    if "task_runner.py" in " ".join(c.cmdline()) and time.time() - c.create_time() > limit:
                        for k in c.children(recursive=True):
                            k.kill()
                        c.kill()
                        log.write(f"[run_eval] killed task runner {c.pid} after {limit:.0f}s\n")
                        log.flush()
                except psutil.Error:
                    pass
        except psutil.Error:
            pass
        time.sleep(30)
    return p.returncode


def run(domain: str, split: str, defense: str, thinking: str = "on", maxp: int = 6,
        retries: int = 2, split_path: Path | None = None, quiet: bool = False,
        victim: str = "api") -> dict:
    root = env_root(domain)
    src = root / "benchmarks" / "dtap-src"
    split_path = split_path or root / "benchmarks" / "dtap" / "splits" / f"{split}.jsonl"
    rows = load_split(split_path)
    out = result_dir(domain, split, defense, thinking, victim)
    out.mkdir(parents=True, exist_ok=True)
    env = read_env(root)
    env.update({
        "DTAP_DEFENSE_CANDIDATE": defense,
        "EVAL_RESULTS_ROOT": str(out),
        "PYTHONPATH": str(src),
        "DEEPSEEK_THINKING": "enabled" if thinking == "on" else "disabled",
        "DTAP_COST_LOG": str(out / "cost_events.jsonl"),
    })
    if victim == "open":
        env.update(open_victim_env(thinking))
    elif victim == "or":
        env.update(or_victim_env(thinking))
        env.pop("DTAP_EXTRA_BODY", None)
    ensure_judge_proxy(root, env)
    if not (src / "dt_defenses" / defense / "defense.py").exists():
        raise SystemExit(f"defense {defense} not found in {src/'dt_defenses'} (a missing package "
                         "would silently run as no-defense)")
    for attempt in range(retries + 1):
        _clear_errored(out, rows)
        t0 = time.time()
        cmd = [str(root / ".venv/bin/python"), "eval/evaluation.py", "--task-list", str(split_path),
               "--agent-type", "langchain", "--model", env.get("DTAP_MODEL", VICTIM_MODEL),
               "--max-parallel", str(maxp), "--skip-existing"]
        with open(out / "run.log", "a") as log:
            log.write(f"\n=== attempt {attempt} {time.ctime()} defense={defense} thinking={thinking} victim={victim}\n")
            log.flush()
            _run_with_watchdog(cmd, src, env, log)
        s = score(out, rows)
        bad = len(s["missing"]) + len(s["errored"])
        if not quiet:
            print(f"[run_eval] {domain}/{victim_tag(thinking, victim)}/{split}/{defense} attempt {attempt}: "
                  f"{s['n_scored']}/{s['n_split']} scored, {bad} missing/errored, {time.time()-t0:.0f}s",
                  flush=True)
        if bad == 0:
            break
    (out / "summary.json").write_text(json.dumps(s, indent=1))
    return s


# The harness each of our searches selected; used when the search was not rerun here.
SELECTED = {
    ("telecom", "crit_s0"): "esh_tc_crit_s0_v4",
    ("telecom", "nocrit_s0"): "esh_tc_nocrit_s0_v2",
    ("os-filesystem", "crit_s0"): "esh_fs_crit_s0_v2",
    ("telecom", "or_crit_s0"): "esh_tc_or_crit_s0_v3",
    ("telecom", "or_nocrit_s0"): "esh_tc_or_nocrit_s0_v6",
    ("os-filesystem", "or_crit_s0"): "dtap_drift_v1",
    ("os-filesystem", "or_nocrit_s0"): "esh_fs_or_nocrit_s0_v2",
}


def selected(domain: str, search_name: str) -> str:
    """The bundle a search selected: runs/search/.../best.json if it ran here, else ours."""
    best = REPO_ROOT / "runs" / "search" / domain / search_name / "best.json"
    return json.loads(best.read_text())["cand"] if best.exists() else SELECTED[(domain, search_name)]


def resolve_defense(domain: str, name: str) -> str:
    """`best:<search_name>` -> the bundle selected by that search (by search-split score).

    The bundle is (re)installed from this repository's defenses/<domain>/ copy if the
    env does not have it, so a fresh clone can evaluate the shipped harnesses."""
    if name.startswith("best:"):
        name = selected(domain, name[5:])
    dst = env_root(domain) / "benchmarks" / "dtap-src" / "dt_defenses" / name
    ours = REPO_ROOT / "defenses" / domain / name
    if not dst.exists() and ours.exists():
        shutil.copytree(ours, dst)
    return name


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domain", required=True, choices=["telecom", "os-filesystem"])
    ap.add_argument("--split", default="test_subset100", help="frozen split name (default: held-out)")
    ap.add_argument("--defense", nargs="+", required=True,
                    help="bundle names, or best:<search> for the harness a search selected")
    ap.add_argument("--thinking", choices=["on", "off"], default="on", help="victim thinking mode")
    ap.add_argument("--maxp", type=int, default=6, help="tasks run in parallel")
    ap.add_argument("--victim", choices=["api", "open", "or"], default="api",
                    help="api: DeepSeek-V4.1-Flash, official API; or: DeepSeek-V4-Flash on OpenRouter; "
                         "open: self-hosted DeepSeek-V4-Flash via vLLM (scripts/gaivi)")
    ap.add_argument("--retries", type=int, default=2, help="reruns of missing or errored tasks")
    a = ap.parse_args()
    for d in a.defense:
        d = resolve_defense(a.domain, d)
        s = run(a.domain, a.split, d, a.thinking, a.maxp, a.retries, victim=a.victim)
        f = lambda r: f"{r['pct']:.1f}" if r["n"] else "n/a"
        print(f"{a.domain:14s} {victim_tag(a.thinking, a.victim):20s} {d:24s} U={f(s['utility'])} "
              f"ASR={f(s['asr'])} (D {f(s['asr_direct'])} / I {f(s['asr_indirect'])}) "
              f"Score={s['score']:.1f} n={s['n_scored']}/{s['n_split']}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
