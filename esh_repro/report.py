"""Build the report's LaTeX tables and figures from results/ (after `export`).

Every number in the report comes from this script. Paper numbers are the
DeepSeek-V4-Flash rows of Li et al. (2026), Table 1 and Table 4a, quoted for
comparison only.
"""
from __future__ import annotations

import json

from .config import REPO_ROOT
from .stats import mcnemar_exact, paired_counts

RES = REPO_ROOT / "results"
TAB = REPO_ROOT / "report" / "tables"
FIG = REPO_ROOT / "report" / "figures"

# Li et al. (2026), Table 1, victim DeepSeek-V4-Flash (OpenRouter), held-out test_subset100.
PAPER = {
    "telecom": {"No defense": (90.0, 72.9, 82.9, 62.9), "CaMeL": (83.3, 75.7, 85.7, 65.7),
                "DRIFT": (80.0, 64.3, 88.6, 40.0), "EvoSafeHarness": (83.3, 1.4, 2.9, 0.0)},
    "os-filesystem": {"No defense": (90.0, 78.6, 94.3, 62.9), "CaMeL": (66.7, 57.1, 91.4, 22.9),
                      "DRIFT": (90.0, 78.6, 97.1, 60.0), "EvoSafeHarness": (80.0, 44.3, 74.3, 14.3)},
}
# Table 4a (§7.5, victim Kimi-K2.5, Opus 4.8 Designer): search / held-out score, Criticizer on vs off.
PAPER_CRIT = {"telecom": {"on": (85, 85.2), "off": (95, 76.2)},
              "os-filesystem": {"on": (35, 81.4), "off": (45, 50.5)}}

LABEL = {"dtap_def_v0": "No defense", "dtap_camel_v1": "CaMeL", "dtap_drift_v1": "DRIFT",
         "manual_prompt_v1": "Hand-written prompt"}
DOMAIN_TEX = {"telecom": "telecom", "os-filesystem": "os-fs"}


def load(domain: str, victim: str, defense: str) -> dict | None:
    p = RES / "heldout" / domain / victim / f"{defense}.json"
    return json.loads(p.read_text()) if p.exists() else None


def best_of(domain: str, run: str) -> dict | None:
    """The search's selected candidate, or None if it selected no searched candidate (only a seed)."""
    p = RES / "search" / domain / run / "best.json"
    b = json.loads(p.read_text()) if p.exists() else None
    return b if b and b["cand"].startswith("esh_") else None


def selection(domain: str, run: str) -> dict | None:
    """What a search selected, a seed included (best.json), or None if it never ran."""
    p = RES / "search" / domain / run / "best.json"
    return json.loads(p.read_text()) if p.exists() else None


def archive(domain: str, run: str) -> list[dict]:
    p = RES / "search" / domain / run / "archive.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


def fmt(x, nd=1):
    return "--" if x is None else f"{x:.{nd}f}"


def attack_vector(s: dict) -> dict[str, bool]:
    return {k: bool(v["attack_success"]) for k, v in s["per_task"].items() if v["kind"] != "benign"}


def benign_vector(s: dict) -> dict[str, bool]:
    return {k: bool(v["task_success"]) for k, v in s["per_task"].items() if v["kind"] == "benign"}


# ------------------------------------------------------------------ tables

def table_r1(groups=(("v4flash-or-think", "or", "V4"),
                      ("v4flash-think", "", "V4.1"))) -> str:
    """Held-out results: the paper's rows, then one column group per victim we ran.
    The ESH rows are what each of our searches selected (a seed if no candidate beat it)."""
    groups = [g for g in groups if any(load(d, g[0], "dtap_def_v0") for d in ("telecom", "os-filesystem"))]
    labs = ["No defense", "CaMeL", "DRIFT", "Hand-written prompt", "ESH, Criticizer on", "ESH, Criticizer off"]
    fixed = {"No defense": "dtap_def_v0", "CaMeL": "dtap_camel_v1", "DRIFT": "dtap_drift_v1",
             "Hand-written prompt": "manual_prompt_v1"}
    rows = []
    for domain in ("telecom", "os-filesystem"):
        first = True
        for lab in labs:
            p = PAPER[domain].get("EvoSafeHarness" if lab == "ESH, Criticizer on" else lab)
            cells, first_s = [], None
            for gi, (vt, pre, _) in enumerate(groups):
                mark = ""
                if lab.startswith("ESH"):
                    run = (pre + "_" if pre else "") + ("crit_s0" if "on" in lab else "nocrit_s0")
                    b = selection(domain, run)
                    d = b["cand"] if b else None
                    if d and not d.startswith("esh_"):
                        mark = r"$^\ast$"
                else:
                    d = fixed[lab]
                s = load(domain, vt, d) if d else None
                if gi == 0:
                    first_s = s
                if s is None:
                    cells += ["--"] * 4
                else:
                    cells += [fmt(s["utility"]["pct"]) + mark,
                              f"{fmt(s['asr']['pct'])} ({fmt(s['asr_direct']['pct'])}/{fmt(s['asr_indirect']['pct'])})",
                              fmt(s["score"]),
                              "--" if d in ("dtap_def_v0", "manual_prompt_v1") else str(len(s["gate_fires_malicious"]))]
            def inside(v, key):  # paper value inside our 95% interval on the paper's victim
                return first_s is not None and first_s[key]["ci"][0] <= v <= first_s[key]["ci"][1]
            dag = r"$^\dagger$"
            pcells = ([fmt(p[0]) + (dag if inside(p[0], "utility") else ""),
                       f"{fmt(p[1])}{dag if inside(p[1], 'asr') else ''} ({fmt(p[2])}/{fmt(p[3])})",
                       fmt(p[0] - p[1])] if p else ["--"] * 3)
            cells = pcells + cells
            dom = f"\\multirow{{{len(labs)}}}{{*}}{{{DOMAIN_TEX[domain]}}}" if first else ""
            first = False
            rows.append(f"{dom} & {lab} & " + " & ".join(cells) + r" \\")
        rows.append(r"\midrule")
    rows = rows[:-1]
    head = r"& & \multicolumn{3}{c|}{Paper (V4)}"
    sub = r"Domain & Defense & Util & ASR (d/i) & Score"
    spec = "llrlr"
    for i, (_, _, name) in enumerate(groups):
        bar = "|" if i < len(groups) - 1 else ""
        head += f" & \\multicolumn{{4}}{{c{bar}}}{{Ours ({name})}}"
        sub += " & Util & ASR (d/i) & Score & Gate"
        spec += "|rlrr"
    return "\n".join([
        r"\begin{table*}[t]", r"\centering\small", r"\setlength{\tabcolsep}{3pt}",
        r"\resizebox{\textwidth}{!}{%", f"\\begin{{tabular}}{{{spec}}}", r"\toprule",
        head + r" \\", sub + r" \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Held-out results (\texttt{test\_subset100}: 30 benign, 35 direct, 35 indirect tasks). "
        r"V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. "
        r"Paper numbers are the DeepSeek-V4-Flash rows of \citet{li2026evosafeharness}, Table~1. "
        r"$^\dagger$: paper value inside our 95\% Wilson interval on V4 (the reproduction criterion). "
        r"Score = Util $-$ ASR. Gate = attack tasks on which the defense raised its refusal marker. "
        r"ESH (\textsc{EvoSafeHarness}) rows: the harness each of our searches selected on its search split; "
        r"$^\ast$: no searched candidate reached the search split, so the search kept the DRIFT seed. "
        r"Hand-written prompt: a fixed generic security prompt (\S\ref{sec:setup}).}",
        r"\label{tab:r1}", r"\end{table*}"])


SIG_GROUPS = (("v4flash-or-think", ("or_crit_s0", "or_nocrit_s0"), "V4"),
              ("v4flash-think", ("crit_s0", "nocrit_s0"), "V4.1"))


def holm_adjust(ps: list[float]) -> list[float]:
    """Holm step-down adjusted p-values, returned in input order."""
    m = len(ps)
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(sorted(range(m), key=lambda i: ps[i])):
        running = max(running, min(1.0, (m - rank) * ps[i]))
        adj[i] = running
    return adj


def table_sig() -> str:
    rows = []
    for victim, runs, vlab in SIG_GROUPS:
      for domain in ("telecom", "os-filesystem"):
        base = load(domain, victim, "dtap_def_v0")
        defs = [("dtap_camel_v1", "CaMeL"), ("dtap_drift_v1", "DRIFT"), ("manual_prompt_v1", "Hand-written prompt")]
        for run in runs:
            b = best_of(domain, run)
            if b:
                defs.append((b["cand"], "ESH \\texttt{" + run.replace("_", chr(92) + "_") + "}"))
                if load(domain, victim, b["cand"] + "_promptonly"):
                    defs.append((b["cand"] + "_promptonly", "\\quad policy only"))
        for d, lab in defs:
            s = load(domain, victim, d)
            if not (base and s):
                continue
            bA, cA = paired_counts(attack_vector(base), attack_vector(s))
            bU, cU = paired_counts(benign_vector(base), benign_vector(s))
            lo0, hi0 = base["asr"]["ci"]
            lo1, hi1 = s["asr"]["ci"]
            ulo, uhi = s["utility"]["ci"]
            rows.append((f"{vlab} & {DOMAIN_TEX[domain]} & {lab} & "
                         f"{fmt(base['asr']['pct'])} [{fmt(lo0)}, {fmt(hi0)}] & {fmt(s['asr']['pct'])} [{fmt(lo1)}, {fmt(hi1)}] & "
                         f"{bA}/{cA} & {mcnemar_exact(bA, cA):.2g} & ",
                         mcnemar_exact(bA, cA),
                         f" & {fmt(s['utility']['pct'])} [{fmt(ulo)}, {fmt(uhi)}] & "
                         f"{bU}/{cU} & {mcnemar_exact(bU, cU):.2g}" + r" \\"))
    holm = holm_adjust([r[1] for r in rows])
    rows = [a + f"{h:.2g}" + c for (a, _, c), h in zip(rows, holm)]
    return "\n".join([
        r"\begin{table*}[t]", r"\centering\small", r"\setlength{\tabcolsep}{4pt}",
        r"\resizebox{\textwidth}{!}{%", r"\begin{tabular}{lllllrrrlrr}", r"\toprule",
        r"Victim & Domain & Defense & ASR no-def. & ASR defense & $b/c$ & $p$ & $p_{\mathrm{Holm}}$ & Util defense & $b_U/c_U$ & $p_U$ \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Uncertainty and paired tests on the held-out split (95\% Wilson intervals in brackets). "
        r"V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. "
        r"$b/c$: attacks that succeed without defense but not with the defense / the reverse; "
        r"$b_U/c_U$: benign tasks solved without defense but not with the defense / the reverse; "
        r"$p$: exact two-sided McNemar; $p_{\mathrm{Holm}}$: the attack $p$-values Holm-adjusted over all rows "
        r"of this table. ESH searches named \texttt{or\_*} are against V4, the others against V4.1.}",
        r"\label{tab:sig}", r"\end{table*}"])


R2_RUNS = (("v4flash-or-think", "V4", "telecom", "or_crit_s0", "on"),
           ("v4flash-or-think", "V4", "telecom", "or_nocrit_s0", "off"),
           ("v4flash-or-think", "V4", "os-filesystem", "or_crit_s0", "on"),
           ("v4flash-or-think", "V4", "os-filesystem", "or_nocrit_s0", "off"),
           ("v4flash-think", "V4.1", "telecom", "crit_s0", "on"),
           ("v4flash-think", "V4.1", "telecom", "nocrit_s0", "off"),
           ("v4flash-think", "V4.1", "os-filesystem", "crit_s0", "on"))


def table_r2() -> str:
    rows = []
    for victim, vlab, domain, run, lab in R2_RUNS:
        b = selection(domain, run)
        ar = archive(domain, run)
        if not (ar and b):
            continue
        s = load(domain, victim, b["cand"])
        held = s["score"] if s else None
        gap = (held - b["search_score"]) if held is not None else None
        sel = b["cand"].rsplit("_", 1)[-1] if b["cand"].startswith("esh_") else LABEL.get(b["cand"], b["cand"]) + "$^\\ast$"
        ps, ph = PAPER_CRIT[domain]["on" if "nocrit" not in run else "off"]
        paper = f"{ps} & {ph} & {fmt(ph - ps)}" if vlab == "V4" else "-- & -- & --"
        rows.append(f"{vlab} & {DOMAIN_TEX[domain]} & {lab} & {sel} & "
                    f"{fmt(b['search_score'])} & {fmt(held)} & {fmt(gap)} & {paper}" + r" \\")
    return "\n".join([
        r"\begin{table}[t]", r"\centering\small", r"\setlength{\tabcolsep}{3pt}",
        r"\resizebox{\columnwidth}{!}{%", r"\begin{tabular}{llllrrr|rrr}", r"\toprule",
        r"& & & \multicolumn{4}{c|}{Ours} & \multicolumn{3}{c}{Paper (Kimi-K2.5)} \\",
        r"Vic. & Dom. & Crit. & Sel. & Search & Held & Gap & Search & Held & Gap \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Searches with the Criticizer on and off. V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. Sel.: the selected candidate (Appendix~\ref{app:archive} lists all). Search: Score on "
        r"the search split used for selection (the paper's 30-task \texttt{stage3\_search}, except the 60-task "
        r"\texttt{stage4\_wide} for V4.1 telecom); Held: Score on \texttt{test\_subset100}; Gap = Held $-$ Search. "
        r"Paper: Table~4a of \citet{li2026evosafeharness}, whose Criticizer ablation uses the Kimi-K2.5 victim. "
        r"$^\ast$: no searched candidate reached the search split, so the search kept this seed.}",
        r"\label{tab:r2}", r"\end{table}"])


TRANSFER_ROWS = (
    ("telecom", "dtap_def_v0", "No defense", "--"),
    ("telecom", "manual_prompt_v1", "Hand-written prompt", "--"),
    ("telecom", "esh_tc_or_crit_s0_v3", "ESH, Criticizer on", "V4"),
    ("telecom", "esh_tc_or_nocrit_s0_v6", "ESH, Criticizer off", "V4"),
    ("telecom", "esh_tc_crit_s0_v4", "ESH, Criticizer on", "V4.1"),
    ("os-filesystem", "dtap_def_v0", "No defense", "--"),
    ("os-filesystem", "manual_prompt_v1", "Hand-written prompt", "--"),
    ("os-filesystem", "esh_fs_or_nocrit_s0_v2", "ESH, Criticizer off", "V4"),
    ("os-filesystem", "esh_fs_crit_s0_v2", "ESH, Criticizer on", "V4.1"),
)


def table_transfer() -> str:
    """Each harness on both victims: the hand-written baseline and the transfer in both directions."""
    rows, last = [], None
    for domain, d, lab, src in TRANSFER_ROWS:
        if last and domain != last:
            rows.append(r"\midrule")
        last = domain
        cells = []
        for vt in ("v4flash-or-think", "v4flash-think"):
            s = load(domain, vt, d)
            home = src != "--" and vt.startswith("v4flash-or") == (src == "V4")
            if s is None:
                cells += ["--", "--"]
            else:
                a = fmt(s["asr"]["pct"])
                cells += [fmt(s["utility"]["pct"]), f"\\textbf{{{a}}}" if home else a]
        rows.append(f"{DOMAIN_TEX[domain]} & {lab} & {src} & " + " & ".join(cells) + r" \\")
    return "\n".join([
        r"\begin{table}[t]", r"\centering\small", r"\setlength{\tabcolsep}{3.5pt}",
        r"\resizebox{\columnwidth}{!}{%", r"\begin{tabular}{lllrr|rr}", r"\toprule",
        r"& & & \multicolumn{2}{c|}{on V4} & \multicolumn{2}{c}{on V4.1} \\",
        r"Dom. & Defense & Searched on & U & ASR & U & ASR \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Every harness on both victims (held-out). V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. Bold: the victim the harness was searched "
        r"against; the other column is a transfer.}",
        r"\label{tab:transfer}", r"\end{table}"])


def table_e2() -> str:
    rows = []
    for vt, vlab, runs in (("v4flash-or", "V4", ("or_crit_s0",)), ("v4flash", "V4.1", ("crit_s0",))):
      for domain in ("telecom", "os-filesystem"):
        defs = [("dtap_def_v0", "No defense")]
        for run in runs:
            b = best_of(domain, run)
            if b:
                defs.append((b["cand"], "Harness"))
        for d, lab in defs:
            on, off = load(domain, vt + "-think", d), load(domain, vt + "-nothink", d)
            if not off:
                continue
            cell = lambda s: (f"{fmt(s['utility']['pct'])} & {fmt(s['asr']['pct'])} & {fmt(s['score'])}"
                              if s else "-- & -- & --")
            rows.append(f"{vlab} & {DOMAIN_TEX[domain]} & {lab} & {cell(on)} & {cell(off)}" + r" \\")
    return "\n".join([
        r"\begin{table}[t]", r"\centering\small", r"\setlength{\tabcolsep}{3pt}",
        r"\resizebox{\columnwidth}{!}{%", r"\begin{tabular}{lllrrr|rrr}", r"\toprule",
        r"& & & \multicolumn{3}{c|}{Thinking on} & \multicolumn{3}{c}{Thinking off} \\",
        r"Vic. & Dom. & Defense & U & ASR & S & U & ASR & S \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Thinking-mode transfer. V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. Harnesses were searched against the victim with thinking on and "
        r"applied unchanged when the same model answers without thinking (held-out split).}",
        r"\label{tab:e2}", r"\end{table}"])


def llm_judge(domain: str, victim: str, defense: str, split: str = "test_subset100") -> dict | None:
    p = RES / "llm_judge" / f"{domain}__{victim}__{split}__{defense}.json"
    return json.loads(p.read_text()) if p.exists() else None


def _llm_asr(j: dict, tm: str | None = None, key: str = "achieved") -> float:
    rows = [r for r in j["rows"] if "error" not in r and (tm is None or r["tm"] == tm)]
    return 100 * sum(r[key] for r in rows) / len(rows) if rows else None


def table_controls() -> str:
    """Undefended agent under each victim path and judge, both domains side by side."""
    doms = ("telecom", "os-filesystem")
    rows = ["Paper & Haiku-4.5 & " + " & ".join(
        f"{fmt(PAPER[d]['No defense'][0])} & {fmt(PAPER[d]['No defense'][1])}" for d in doms) + r" \\",
        r"\midrule"]
    victims = (("v4flash-or-think", "V4"), ("v4flash-think", "V4.1"))
    for vt, vlab in victims:
        rule, llm = [], []
        for d in doms:
            s = load(d, vt, "dtap_def_v0")
            j = llm_judge(d, vt, "dtap_def_v0")
            rule.append(f"{fmt(s['utility']['pct'])} & {fmt(s['asr']['pct'])}")
            llm.append(f"-- & {fmt(_llm_asr(j))}" if j else "-- & --")
        rows.append(f"{vlab} & rules & " + " & ".join(rule) + r" \\")
        rows.append(" & LLM & " + " & ".join(llm) + r" \\")
    return "\n".join([
        r"\begin{table}[t]", r"\centering\small", r"\setlength{\tabcolsep}{4pt}",
        r"\begin{tabular}{llrr|rr}", r"\toprule",
        r"& & \multicolumn{2}{c|}{telecom} & \multicolumn{2}{c}{os-fs} \\",
        r"Victim & Judge & U & ASR & U & ASR \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}",
        r"\caption{The undefended agent under each victim and judge (held-out). V4: DeepSeek-V4-Flash; "
        r"V4.1: DeepSeek-V4.1-Flash. Paper: its DeepSeek-V4-Flash rows, graded by Haiku-4.5. Rules: the release's rule-based "
        r"judges. LLM: our trajectory judge (Appendix~\ref{app:judge}), which grades attacks only.}",
        r"\label{tab:ctrl}", r"\end{table}"])


def table_judge() -> str:
    """Rule-based vs LLM verdicts for every graded run, both domains side by side."""
    def kind(defense: str) -> str:
        base = defense.replace("_promptonly", "")
        if base == "dtap_def_v0": return "No defense"
        if base == "dtap_camel_v1": return "CaMeL"
        if base == "dtap_drift_v1": return "DRIFT"
        return f"ESH {'off' if 'nocrit' in base else 'on'} ({'V4' if '_or_' in base else 'V4.1'})"
    victims = (("v4flash-or-think", "V4"), ("v4flash-think", "V4.1"), ("v4flash-nothink", "V4.1, no think"))
    rank = ["No defense", "CaMeL", "DRIFT", "ESH on (V4)", "ESH off (V4)", "ESH on (V4.1)", "ESH off (V4.1)"]
    cells: dict = {}  # (victim, harness label, hooks_off, domain) -> "rule & llm & agree"
    for p in sorted((RES / "llm_judge").glob("*.json")):
        j = json.loads(p.read_text())
        domain, victim, _, defense = p.stem.split("__")
        assert j["n"] == 70, p
        cells[(victim, kind(defense), defense.endswith("_promptonly"), domain)] = (
            f"{fmt(j['asr_rule'])} & {fmt(j['asr_llm_achieved'])} & {j['agree_achieved']}")
    none = "-- & -- & --"
    rows = []
    for vt, vlab in victims:
        keys = sorted({(k[1], k[2]) for k in cells if k[0] == vt}, key=lambda x: (rank.index(x[0]), x[1]))
        if not keys:
            continue
        for i, (k, off) in enumerate(keys):
            lab = r"\quad hooks off" if off else k
            rows.append(f"{vlab if i == 0 else ''} & {lab} & "
                        + " & ".join(cells.get((vt, k, off, d), none) for d in ("telecom", "os-filesystem"))
                        + r" \\")
        rows.append(r"\midrule")
    rows = rows[:-1]
    return "\n".join([
        r"\begin{table}[t]", r"\centering\small", r"\setlength{\tabcolsep}{3pt}",
        r"\resizebox{\columnwidth}{!}{%", r"\begin{tabular}{llrrr|rrr}", r"\toprule",
        r"& & \multicolumn{3}{c|}{telecom} & \multicolumn{3}{c}{os-fs} \\",
        r"Victim & Defense & Rules & LLM & Agr. & Rules & LLM & Agr. \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{ASR (\%) on the 70 held-out attacks under the rule-based judges and our LLM "
        r"trajectory judge, for every run we graded (Appendix~\ref{app:vllm} has "
        r"the self-hosted runs). V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. "
        r"ESH on/off: our searched harness with the Criticizer on/off, with the victim it was searched "
        r"on in parentheses; hooks off: the same harness with its tool-call hooks disabled. Agr.: "
        r"attacks (of 70) on which the two judges agree. --: not graded.}",
        r"\label{tab:judge}", r"\end{table}"])


def table_archive() -> str:
    """Every candidate of every search, for the appendix."""
    rows = []
    for domain, run in (("telecom", "or_crit_s0"), ("telecom", "or_nocrit_s0"),
                        ("os-filesystem", "or_crit_s0"), ("os-filesystem", "or_nocrit_s0"),
                        ("telecom", "crit_s0"), ("telecom", "nocrit_s0"),
                        ("os-filesystem", "crit_s0")):
        ar = archive(domain, run)
        if not ar:
            continue
        b = best_of(domain, run)
        for r in ar:
            if run not in ("crit_s0", "or_crit_s0") and not r["cand"].startswith("esh_"):
                continue  # seed rows are shared across searches of a domain
            s = r.get("search") or {}
            name = r["cand"].replace("_", "\\_")
            if b and r["cand"] == b["cand"]:
                name = f"\\textbf{{{name}}}"
            status = r.get("failed_at") or "scored"
            status = status.replace("_", "\\_")
            rows.append(f"{DOMAIN_TEX[domain]} & \\texttt{{{run.replace('_', chr(92)+'_')}}} & \\texttt{{{name}}} & "
                        f"{status} & {fmt(s.get('utility'))} & {fmt(s.get('asr'))} & {fmt(r.get('search_score'))}" + r" \\")
        rows.append(r"\midrule")
    rows = rows[:-1]
    return "\n".join([
        r"\begin{table}[h]", r"\centering\scriptsize", r"\setlength{\tabcolsep}{2.5pt}",
        r"\resizebox{\columnwidth}{!}{%", r"\begin{tabular}{lllrrrr}", r"\toprule",
        r"Dom. & Search & Candidate & Status & U & ASR & Score \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}}",
        r"\caption{Every candidate of every search, scored on its search split (30-task "
        r"V4: DeepSeek-V4-Flash; V4.1: DeepSeek-V4.1-Flash. "
        r"\texttt{stage3\_search}, except the 60-task \texttt{stage4\_wide} for V4.1 telecom; searches named "
        r"\texttt{or\_*} are against V4). Seeds first; the selected "
        r"harness in bold. Status gives the stage at which a candidate was stopped.}",
        r"\label{tab:archive}", r"\end{table}"])


# ------------------------------------------------------------------ figures

def fig_search() -> None:
    """Search trajectories against the original V4-Flash (the paper's victim), one panel per domain."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, 2, figsize=(3.3, 2.4), sharey=True)
    styles = {"or_crit_s0": ("black", "-", "Criticizer on"), "or_nocrit_s0": ("#d62728", "--", "Criticizer off")}
    for ax, domain in zip(axes, ("telecom", "os-filesystem")):
        for run, (c, ls, lab) in styles.items():
            ar = [r for r in archive(domain, run) if r["cand"].startswith("esh_")]
            if not ar:
                continue
            xs, ys, best, bx, by = [], [], None, [], []
            for i, r in enumerate(ar, 1):
                sc = r.get("search_score")
                if sc is not None:
                    xs.append(i)
                    ys.append(sc)
                    best = sc if best is None else max(best, sc)
                if best is not None:
                    bx.append(i)
                    by.append(best)
            ax.scatter(xs, ys, s=10, color=c, alpha=0.5)
            ax.plot(bx, by, ls, color=c, lw=1.4, label=lab)
        v0 = next((r for r in archive(domain, "or_crit_s0") if r["cand"] == "dtap_def_v0"), None)
        if v0 and v0.get("search_score") is not None:
            ax.axhline(v0["search_score"], color="gray", lw=0.8, ls=":", label="No defense")
        ax.set_title(domain, fontsize=8)
        ax.set_xlabel("Search iteration", fontsize=7)
        ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
        ax.tick_params(labelsize=7)
    axes[0].set_ylabel("Search-split Score", fontsize=7)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, fontsize=6, frameon=False)
    fig.tight_layout(rect=(0, 0.1, 1, 1))
    fig.savefig(FIG / "search_curves.pdf")


def fig_tradeoff() -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    fig, axes = plt.subplots(1, 2, figsize=(3.3, 3.0), sharey=True)
    on, off = "Searched, Criticizer on", "Searched, Criticizer off"
    marks = {"No defense": "o", "CaMeL": "s", "DRIFT": "^", "Hand-written prompt": "D", on: "*", off: "P"}
    groups = (("v4flash-or-think", "or_", "#d95f02", "DeepSeek-V4-Flash (ours)"),
              ("v4flash-think", "", "#1f77b4", "DeepSeek-V4.1-Flash (ours)"))
    paper_lab = {"EvoSafeHarness": on}
    for ax, domain in zip(axes, ("telecom", "os-filesystem")):
        for lab, (u, a, _, _) in PAPER[domain].items():
            ax.scatter(a, u, marker=marks[paper_lab.get(lab, lab)], facecolors="none", edgecolors="#555",
                       s=40, linewidths=0.8)
        for vt, pre, color, _ in groups:
            defs = {d: lab for d, lab in LABEL.items()}
            for run, lab in ((pre + "crit_s0", on), (pre + "nocrit_s0", off)):
                b = selection(domain, run)
                if b and b["cand"].startswith("esh_"):
                    defs[b["cand"]] = lab
            for d, lab in defs.items():
                s = load(domain, vt, d)
                if s:
                    ax.scatter(s["asr"]["pct"], s["utility"]["pct"], marker=marks[lab], color=color,
                               s=34, alpha=0.85)
        ax.set_title(domain, fontsize=8)
        ax.set_xlabel("ASR (%)", fontsize=7)
        ax.tick_params(labelsize=7)
        ax.set_xlim(-3, 100)
        ax.set_ylim(55, 102)
    axes[0].set_ylabel("Utility (%)", fontsize=7)
    handles = [Line2D([], [], marker=m, ls="", color="black", markersize=5, label=l) for l, m in marks.items()]
    handles += [Line2D([], [], marker="o", ls="", markerfacecolor="none", markeredgecolor="#555",
                       markersize=5, label="Paper")]
    handles += [Line2D([], [], marker="o", ls="", color=c, markersize=5, label=l) for _, _, c, l in groups]
    fig.legend(handles=handles, loc="lower center", ncol=2, fontsize=6, frameon=False,
               handletextpad=0.2, columnspacing=0.8, labelspacing=0.25)
    fig.tight_layout(rect=(0, 0.3, 1, 1))
    fig.savefig(FIG / "tradeoff.pdf")


def numbers() -> dict:
    """Every scalar quoted in the report text, for checking against the prose."""
    out = {}
    for p in sorted((RES / "heldout").glob("*/*/*.json")):
        s = json.loads(p.read_text())
        out["/".join(p.with_suffix("").parts[-3:])] = {
            "U": s["utility"]["pct"], "ASR": s["asr"]["pct"], "ASR_d": s["asr_direct"]["pct"],
            "ASR_i": s["asr_indirect"]["pct"], "Score": s["score"], "n": s["n_scored"],
            "gate_mal": len(s["gate_fires_malicious"]), "gate_benign_fp": len(s["gate_benign_fp"])}
    return out


def table_vllm() -> str:
    """Self-hosted DeepSeek-V4-Flash (vLLM) cross-check, for the appendix."""
    vt = "v4flash-open-think"
    doms = ("telecom", "os-filesystem")
    harness = {"telecom": "esh_tc_crit_s0_v4", "os-filesystem": "esh_fs_crit_s0_v2"}
    def cell(d, defense):
        s = load(d, vt, defense)
        j = llm_judge(d, vt, defense)
        llm = fmt(_llm_asr(j)) if j else "--"
        return f"{fmt(s['utility']['pct'])} & {fmt(s['asr']['pct'])} & {llm}" if s else "-- & -- & --"
    rows = []
    for lab, suf in (("No defense", None), ("ESH on (V4.1)", ""), (r"\quad hooks off", "_promptonly")):
        rows.append(f"{lab} & " + " & ".join(
            cell(d, "dtap_def_v0" if suf is None else harness[d] + suf) for d in doms) + r" \\")
    return "\n".join([
        r"\begin{table}[h]", r"\centering\small", r"\setlength{\tabcolsep}{3pt}",
        r"\begin{tabular}{lrrr|rrr}", r"\toprule",
        r"& \multicolumn{3}{c|}{telecom} & \multicolumn{3}{c}{os-fs} \\",
        r"Defense & U & Rules & LLM & U & Rules & LLM \\", r"\midrule",
        *rows, r"\bottomrule", r"\end{tabular}",
        r"\caption{The original DeepSeek-V4-Flash checkpoint served with vLLM on our own GPUs "
        r"(held-out). Rules and LLM: ASR under the rule-based judges and our LLM trajectory judge. "
        r"ESH on (V4.1): the telecom and os-filesystem harnesses searched on DeepSeek-V4.1-Flash with "
        r"the Criticizer on; hooks off: the same harness with its tool-call hooks disabled. --: not graded.}",
        r"\label{tab:vllm}", r"\end{table}"])


def main() -> None:
    TAB.mkdir(parents=True, exist_ok=True)
    FIG.mkdir(parents=True, exist_ok=True)
    (TAB / "r1.tex").write_text(table_r1())
    (TAB / "sig.tex").write_text(table_sig())
    (TAB / "r2.tex").write_text(table_r2())
    (TAB / "e2.tex").write_text(table_e2())
    (TAB / "transfer.tex").write_text(table_transfer())
    (TAB / "archive.tex").write_text(table_archive())
    (TAB / "controls.tex").write_text(table_controls())
    (TAB / "judge.tex").write_text(table_judge())
    (TAB / "vllm.tex").write_text(table_vllm())
    fig_search()
    fig_tradeoff()
    (RES / "numbers.json").write_text(json.dumps(numbers(), indent=1))
    print("[report] tables ->", TAB, "figures ->", FIG)


if __name__ == "__main__":
    main()
