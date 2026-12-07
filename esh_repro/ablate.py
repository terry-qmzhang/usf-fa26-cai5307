"""Surface ablation of a searched harness: keep only its natural-language policy.

Writes defenses/<domain>/<cand>_promptonly, a copy of the bundle
whose tool-call hooks are disabled (system_prompt_transform is kept unchanged), and
installs it into the domain's DTAP environment. Evaluate it like any defense:

    python -m esh_repro.ablate --domain telecom --cand esh_tc_crit_s0_v4
    python -m esh_repro.run_eval --domain telecom --defense esh_tc_crit_s0_v4_promptonly
"""
from __future__ import annotations

import argparse
import shutil

from .config import REPO_ROOT
from .setup_env import sync_defenses

SUFFIX = '''

# --- ablation (esh_repro.ablate): natural-language policy only, hooks disabled ---
_Base = build().__class__


class _PromptOnly(_Base):
    async def on_pre_tool_call(self, ctx):
        return None

    async def on_post_tool_call(self, ctx, result):
        return None


def build():
    return _PromptOnly()
'''


def find_bundle(domain: str, cand: str):
    places = [REPO_ROOT / "defenses" / domain / cand]
    places += sorted((REPO_ROOT / "runs" / "search" / domain).glob(f"*/candidates/{cand}"))
    for p in places:
        if (p / "defense.py").exists():
            return p
    raise SystemExit(f"bundle {cand} not found under defenses/ or runs/search/")


def prompt_only(domain: str, cand: str) -> str:
    src = find_bundle(domain, cand)
    name = f"{cand}_promptonly"
    dst = REPO_ROOT / "defenses" / domain / name
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    (dst / "defense.py").write_text((src / "defense.py").read_text() + SUFFIX)
    (dst / "__init__.py").write_text(f'"""{name}"""\nfrom .defense import build\n\n__all__ = ["build"]\n')
    (dst / "parent.txt").write_text(f"{cand}\nablation: system_prompt_transform only, hooks disabled\n")
    sync_defenses(domain)
    print(f"[ablate] wrote {dst.relative_to(REPO_ROOT)} and installed it")
    return name


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domain", required=True, choices=["telecom", "os-filesystem"])
    ap.add_argument("--cand", required=True, help="bundle to ablate, e.g. esh_tc_crit_s0_v4")
    a = ap.parse_args()
    prompt_only(a.domain, a.cand)


if __name__ == "__main__":
    main()
