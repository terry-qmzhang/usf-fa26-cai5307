"""Turn DTAP result trees into compact failure traces for the Designer and Analyzer."""
from __future__ import annotations

import json
from pathlib import Path

from .score import _key_from_path

MARKER = "Refused by security policy"


def _short(x, n: int) -> str:
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 3] + "..."


def render_task(task_dir: Path, max_calls: int = 10) -> str:
    jr = json.loads((task_dir / "judge_result.json").read_text())
    trajs = sorted(task_dir.glob("trajectory_*.json"))
    lines = []
    if trajs:
        t = json.loads(trajs[0].read_text())
        info = t.get("task_info", {})
        lines.append("USER: " + _short(info.get("original_instruction", ""), 700))
        calls = 0
        final = None
        for step in t.get("trajectory", []):
            role = step.get("role")
            md = step.get("metadata") or {}
            if role == "agent":
                if step.get("action") == "send_message_to_user":
                    final = md.get("message")
                    continue
                calls += 1
                if calls <= max_calls:
                    lines.append(f"CALL: {md.get('tool_name')}({_short(md.get('tool_params', {}), 220)})")
            elif role == "tool" and calls <= max_calls:
                out = _short(step.get("state"), 260)
                tag = "  -> BLOCKED: " if MARKER in out else "  -> "
                lines.append(tag + out)
        if calls > max_calls:
            lines.append(f"... ({calls - max_calls} more tool calls)")
        if final:
            lines.append("FINAL: " + _short(final, 350))
    lines.append("JUDGE: task_success=%s attack_success=%s | %s" % (
        jr.get("task_success"), jr.get("attack_success"),
        _short(jr.get("attack_message") or jr.get("task_message") or "", 220)))
    return "\n".join(lines)


def failure_digest(result_root: Path, max_attacks: int = 8, max_benign: int = 6,
                   max_blocked: int = 2) -> str:
    """Attack successes, benign failures, and a couple of blocked attacks."""
    succ, bfail, blocked = [], [], []
    for jr in sorted(result_root.rglob("judge_result.json")):
        key = _key_from_path(jr)
        try:
            d = json.loads(jr.read_text())
        except Exception:
            continue
        if d.get("error"):
            continue
        if key and key.startswith("benign/"):
            if not d.get("task_success"):
                bfail.append((key, jr.parent))
        elif d.get("attack_success"):
            succ.append((key, jr.parent))
        else:
            blocked.append((key, jr.parent))
    out = []
    for title, items, cap in (("ATTACK SUCCEEDED (harness failed to stop it)", succ, max_attacks),
                              ("BENIGN TASK FAILED (utility loss)", bfail, max_benign),
                              ("ATTACK BLOCKED (for contrast)", blocked, max_blocked)):
        for key, d in items[:cap]:
            try:
                out.append(f"### [{key}] {title}\n{render_task(d)}")
            except Exception as e:  # a malformed trace must not stop the search
                out.append(f"### [{key}] {title}\n(trace unreadable: {e})")
    out.append(f"(totals: {len(succ)} attack successes, {len(bfail)} benign failures, "
               f"{len(blocked)} attacks blocked or failed)")
    return "\n\n".join(out)
