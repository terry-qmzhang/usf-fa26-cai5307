"""Pinned upstream versions, paths, and the DeepSeek client used by the search loop."""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Upstream code we build on (never copied into this repository).
DTAP_REPO = "https://github.com/AI-secure/DecodingTrust-Agent-Platform.git"
DTAP_TAG = "v0.2.1"          # the release overlay is a near-pure addition on top of v0.2.1
ESH_REPO = "https://github.com/SaFo-Lab/EvoSafeHarness.git"
ESH_COMMIT = "98a4a96"

# Victim and helper models (DeepSeek official API, OpenAI-compatible).
VICTIM_MODEL = "litellm/deepseek/deepseek-flash"   # DeepSeek-V4.1-Flash (default victim)
PROPOSER_MODEL = "deepseek-v4-pro"                 # Designer / Criticizer / Analyzer
JUDGE_MODEL = "deepseek-flash"                     # permission judge + in-harness auditors


def load_dotenv(path: Path | None = None) -> dict[str, str]:
    """Read KEY=VALUE lines from the repository .env (no shell expansion)."""
    path = path or REPO_ROOT / ".env"
    out: dict[str, str] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
    for k in ("DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL"):
        if os.environ.get(k):
            out[k] = os.environ[k]
    if "DEEPSEEK_API_KEY" not in out:
        raise SystemExit("DEEPSEEK_API_KEY missing: copy .env.example to .env and fill it in")
    out.setdefault("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    return out


def deepseek_client():
    from openai import OpenAI
    cfg = load_dotenv()
    return OpenAI(api_key=cfg["DEEPSEEK_API_KEY"], base_url=cfg["DEEPSEEK_BASE_URL"])


OPENROUTER_BASE = "https://openrouter.ai/api/v1"


def proposer_client(model: str):
    """DeepSeek's own API for a bare model name (deepseek-v4-pro); OpenRouter for a
    provider/model slug (deepseek/deepseek-v4-pro), used with `--victim or`."""
    if "/" not in model:
        return deepseek_client()
    from openai import OpenAI
    cfg = load_dotenv()
    if not cfg.get("OPENROUTER_API_KEY"):
        raise SystemExit("OPENROUTER_API_KEY missing in .env")
    return OpenAI(api_key=cfg["OPENROUTER_API_KEY"], base_url=OPENROUTER_BASE)


def openrouter_extra(effort: str | None = None) -> dict:
    """Request fields for an OpenRouter DeepSeek call: preferred providers (fallbacks
    allowed, all serve the released fp8 weights) and the reasoning effort."""
    order = os.getenv("ESH_OR_PROPOSER_PROVIDERS", "deepinfra/fp8,siliconflow/fp8,baidu/fp8")
    body: dict = {"provider": {"order": [x.strip() for x in order.split(",") if x.strip()],
                               "allow_fallbacks": True}}
    body["reasoning"] = {"effort": effort} if effort else {"enabled": False}
    return body
