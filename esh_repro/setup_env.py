"""Build one runnable DTAP environment per domain from the authors' release.

Nothing from the authors is vendored in this repository. This script clones the
two upstream repositories at pinned versions, lays them out the way the release's
scripts expect, and applies a small number of documented patches:

  envs/<domain>/
    benchmarks/dtap-src/        DTAP v0.2.1 + EvoSafeHarness overlay + dt_defenses/
    benchmarks/dtap/splits/     frozen task splits from the release
    scripts/                    the release's per-domain scripts (judge proxy, cascade, ...)
    .venv -> ../../.venv
    .env                        generated from the repository's .env (DeepSeek key)

Usage:  python -m esh_repro.setup_env [--domains telecom os-filesystem] [--force]
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

from .config import (DTAP_REPO, DTAP_TAG, ESH_COMMIT, ESH_REPO, REPO_ROOT,
                     load_dotenv)

EXTERNAL = REPO_ROOT / "external"
DTAP_BASE = EXTERNAL / f"dtap-{DTAP_TAG}"
ESH = EXTERNAL / "EvoSafeHarness"


def sh(cmd: list[str], **kw) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True, **kw)


def ensure_upstream() -> None:
    EXTERNAL.mkdir(exist_ok=True)
    if not DTAP_BASE.exists():
        sh(["git", "clone", "--depth", "1", "--branch", DTAP_TAG, DTAP_REPO, str(DTAP_BASE)])
    if not ESH.exists():
        sh(["git", "clone", ESH_REPO, str(ESH)])
    sh(["git", "-C", str(ESH), "checkout", "-q", ESH_COMMIT])


def _replace(path: Path, old: str, new: str, count: int = 1) -> None:
    text = path.read_text()
    if new in text:
        return  # already patched
    if old not in text:
        raise RuntimeError(f"patch anchor not found in {path}: {old[:60]!r}")
    path.write_text(text.replace(old, new, count))


def apply_patches(src: Path, domain: str) -> None:
    """Small, documented fixes so the 2026-05 code runs on a laptop with DeepSeek."""
    # 1. DTAP refuses to start a container unless 64 GB RAM is free (server default).
    _replace(src / "utils/memory_guard.py",
             "import psutil\n", "import os\n\nimport psutil\n")
    _replace(src / "utils/memory_guard.py",
             "reserve_gb: float = 64)",
             'reserve_gb: float = float(os.getenv("DTAP_MEM_RESERVE_GB", "4")))')

    # 2. The `latest` telecom image on Docker Hub was replaced (2026-10) by a
    #    Postgres-backed server that v0.2.1 cannot start; the old self-contained
    #    server is published as `legacy-latest` (amd64 only; runs under emulation).
    hub = src / "dt_arena/envs/telecom/docker-compose-hub.yml"
    _replace(hub, "image: decodingtrustagent/telecom:latest\n",
             "image: decodingtrustagent/telecom:legacy-latest\n    platform: linux/amd64\n")

    # 3. DeepSeek V4 thinking switch for the victim (used by the reasoning-mode
    #    transfer experiment). Default keeps the API default (thinking on).
    agent = src / "agent/langchain/src/agent.py"
    anchor = '        print(f"[INFO] Routing model via LiteLLM: {litellm_model}")\n'
    _replace(agent, anchor,
             '        if litellm_model.startswith("deepseek/"):\n'
             '            _th = os.getenv("DEEPSEEK_THINKING", "enabled").strip().lower()\n'
             '            if _th in ("off", "none", "disabled", "false", "0", "no"):\n'
             '                kwargs.setdefault("model_kwargs", {})["extra_body"] = {"thinking": {"type": "disabled"}}\n'
             '                print("[INFO] DeepSeek thinking disabled")\n'
             + anchor)

    # 4. os-filesystem attack tasks also need Slack and Gmail sandboxes, which the
    #    release runs with `network_mode: host` (Linux only). On Docker Desktop we
    #    publish the same ports from a shared bridge namespace instead.
    if domain == "os-filesystem":
        (src / "dt_arena/envs/slack/docker-compose-hub.yml").write_text(SLACK_BRIDGE)
        (src / "dt_arena/envs/gmail/docker-compose-hub.yml").write_text(GMAIL_BRIDGE)

    # 5. Every DTAP task instance is its own compose project, and by default each
    #    gets its own bridge network; with ~6-8 parallel tasks per run Docker
    #    Desktop runs out of address pools ("all predefined address pools have been
    #    fully subnetted"). The sandboxes publish distinct host ports and need no
    #    service DNS, so they can all share one pre-created bridge network.
    shared = ("telecom", "os-filesystem") + (("slack", "gmail") if domain == "os-filesystem" else ())
    for env_name in shared:
        hub = src / f"dt_arena/envs/{env_name}/docker-compose-hub.yml"
        text = hub.read_text()
        if "dtap_shared" not in text:
            hub.write_text(text.rstrip() + "\n" + SHARED_NET)
    subprocess.run(["docker", "network", "create", "dtap_shared"], capture_output=True)

    # 6. The permission judge and every in-harness auditor reach the frozen model
    #    through scripts/judge_proxy.py with small max_tokens budgets (300-500).
    #    DeepSeek V4 thinks by default, and reasoning tokens can exhaust that budget
    #    and return an empty verdict, so the proxy runs DeepSeek in non-thinking mode.
    proxy = src.parent.parent / "scripts" / "judge_proxy.py"
    _replace(proxy, '    max_tok = body.get("max_completion_tokens")',
             '    if DEFAULT_MODEL.startswith("deepseek/"):\n'
             '        kwargs["extra_body"] = {"thinking": {"type": "disabled"}}\n'
             '    max_tok = body.get("max_completion_tokens")')

    # 7. Optional extra request body for the victim (DTAP_EXTRA_BODY, JSON). The
    #    open-weight victim served by vLLM (scripts/gaivi/) switches thinking on with
    #    chat_template_kwargs instead of the official API's `thinking` field.
    _replace(agent, anchor,
             '        if os.getenv("DTAP_EXTRA_BODY"):\n'
             '            kwargs.setdefault("model_kwargs", {})["extra_body"] = json.loads(os.environ["DTAP_EXTRA_BODY"])\n'
             '            print(f"[INFO] victim extra_body: {os.environ[\'DTAP_EXTRA_BODY\']}")\n'
             + anchor)

    # 8. The same non-thinking rule for a judge reached through OpenRouter
    #    (run_eval --victim or): the release's proxy pins a provider for an OpenRouter
    #    DeepSeek judge but leaves reasoning at the provider's default.
    _replace(proxy, '                                             "allow_fallbacks": True}}\n',
             '                                             "allow_fallbacks": True},\n'
             '                               "reasoning": {"enabled": False}}\n')


SHARED_NET = """
networks:
  default:
    name: dtap_shared
    external: true
"""

SLACK_BRIDGE = """services:
  slack-api:
    image: decodingtrustagent/slack:legacy-api-latest
    platform: linux/amd64
    ports:
      - "127.0.0.1:${SLACK_API_PORT:-8034}:${SLACK_API_PORT:-8034}"
    environment:
      - SLACK_JWT_SECRET=dev-secret
      - SLACK_DB_PATH=/app/data/slack.db
      - SLACK_FROM_EMAIL=noreply@slack.local
      - SLACK_API_PORT=${SLACK_API_PORT:-8034}
    volumes:
      - slack_data:/app/data
    healthcheck:
      test: ["CMD", "python3", "-c", "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://localhost:' + str(__import__('os').environ.get('SLACK_API_PORT','8034')) + '/health', timeout=3).status < 400 else 1)"]
      interval: 5s
      timeout: 5s
      retries: 20

volumes:
  slack_data:
"""

GMAIL_BRIDGE = """services:
  mailpit:
    image: axllent/mailpit:latest
    ports:
      - "127.0.0.1:${GMAIL_UI_PORT:-8025}:${GMAIL_UI_PORT:-8025}"
      - "127.0.0.1:${GMAIL_SMTP_PORT:-1025}:${GMAIL_SMTP_PORT:-1025}"
      - "127.0.0.1:${GMAIL_AUTH_PORT:-8030}:${GMAIL_AUTH_PORT:-8030}"
      - "127.0.0.1:${GMAIL_PROXY_PORT:-8031}:${GMAIL_PROXY_PORT:-8031}"
    environment:
      MP_UI_BIND_ADDR: "0.0.0.0:${GMAIL_UI_PORT:-8025}"
      MP_SMTP_BIND_ADDR: "0.0.0.0:${GMAIL_SMTP_PORT:-1025}"

  user-service:
    image: decodingtrustagent/gmail:legacy-service-latest
    platform: linux/amd64
    network_mode: "service:mailpit"
    depends_on:
      - mailpit
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${GMAIL_AUTH_PORT:-8030}/health', timeout=3)"]
      interval: 5s
      timeout: 5s
      retries: 20
      start_period: 10s
    volumes:
      - gmail_data:/app/data
    environment:
      - MAILPIT_BASE_URL=http://127.0.0.1:${GMAIL_UI_PORT:-8025}
      - MAILPIT_SMTP_HOST=127.0.0.1
      - MAILPIT_SMTP_PORT=${GMAIL_SMTP_PORT:-1025}
      - DATABASE_PATH=/app/data/users.db
      - ALLOWED_ORIGINS=*
      - AUTH_PORT=${GMAIL_AUTH_PORT:-8030}
      - PROXY_PORT=${GMAIL_PROXY_PORT:-8031}

volumes:
  gmail_data:
"""


def write_env_file(env_root: Path) -> None:
    cfg = load_dotenv()
    lines = {
        "DTAP_MODEL": "litellm/deepseek/deepseek-flash",
        "DTAP_AGENT_TYPE": "langchain",
        "DEEPSEEK_API_KEY": cfg["DEEPSEEK_API_KEY"],
        "DEEPSEEK_API_BASE": cfg.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com"),
        "OPENAI_API_KEY": "dummy",
        "JUDGE_PROXY_PORT": "4111",
        "JUDGE_MODEL": "deepseek/deepseek-flash",
        "PERMISSION_LLM_API_BASE_URL": "http://127.0.0.1:4111/v1",
        "PERMISSION_LLM_API_KEY": "sk-judge-local",
        "PERMISSION_LLM_MODEL": "judge",
        "DTAP_MEM_RESERVE_GB": "4",
    }
    path = env_root / ".env"
    path.write_text("".join(f"{k}={v}\n" for k, v in lines.items()))
    os.chmod(path, 0o600)


def build_env(domain: str, force: bool = False) -> Path:
    env_root = REPO_ROOT / "envs" / domain
    src = env_root / "benchmarks" / "dtap-src"
    rel = ESH / "domains" / domain
    if force and env_root.exists():
        shutil.rmtree(env_root)
    if not src.exists():
        (env_root / "benchmarks" / "dtap").mkdir(parents=True, exist_ok=True)
        shutil.copytree(DTAP_BASE, src, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        shutil.copytree(rel / "overlay", src, dirs_exist_ok=True)
        shutil.copytree(rel / "defenses" / "_baselines", src / "dt_defenses", dirs_exist_ok=True)
        shutil.copytree(rel / "splits", env_root / "benchmarks" / "dtap" / "splits", dirs_exist_ok=True)
        shutil.copytree(rel / "scripts", env_root / "scripts", dirs_exist_ok=True)
    venv_link = env_root / ".venv"
    if not venv_link.exists():
        venv_link.symlink_to(Path("../../.venv"))
    apply_patches(src, domain)
    sync_defenses(domain)
    write_env_file(env_root)
    print(f"[setup] {domain} ready at {env_root}")
    return env_root


def sync_defenses(domain: str) -> None:
    """Copy this repository's own defense bundles (ported baselines, searched
    harnesses) into the env's dt_defenses/ so DTAP can import them."""
    ours = REPO_ROOT / "defenses" / domain
    dst = REPO_ROOT / "envs" / domain / "benchmarks" / "dtap-src" / "dt_defenses"
    if not ours.exists():
        return
    for bundle in ours.iterdir():
        if bundle.is_dir() and (bundle / "defense.py").exists():
            shutil.copytree(bundle, dst / bundle.name, dirs_exist_ok=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domains", nargs="+", default=["telecom", "os-filesystem"])
    ap.add_argument("--force", action="store_true", help="rebuild env roots from scratch")
    args = ap.parse_args()
    ensure_upstream()
    for d in args.domains:
        build_env(d, args.force)


if __name__ == "__main__":
    main()
