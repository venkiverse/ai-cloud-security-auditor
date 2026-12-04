"""Render findings (and the optional AI plan) as Markdown."""
from __future__ import annotations

import datetime as dt

from .ai_report import SecurityReport, redact
from .checks import Finding


def findings_table(findings: list[Finding]) -> str:
    if not findings:
        return "No issues found by the automated checks.\n"
    rows = ["| Severity | Check | Resource | Region | Detail |", "| --- | --- | --- | --- | --- |"]
    for f in findings:
        rows.append(f"| {f.severity} | {f.check} | `{redact(f.resource)}` | {f.region} | {f.detail} |")
    return "\n".join(rows) + "\n"


def render(findings: list[Finding], errors: list[str], ai: SecurityReport | None) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    out = [
        "# AWS Security Audit Report",
        f"Generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC · "
        + " · ".join(f"{k}: {v}" for k, v in counts.items()),
        "",
    ]
    if ai:
        out += [f"## Summary (risk score {ai.risk_score}/100)", "", ai.executive_summary, ""]
        if ai.quick_wins:
            out += ["### Quick wins", ""] + [f"- {w}" for w in ai.quick_wins] + [""]
        out += ["## Remediation plan", ""]
        for r in sorted(ai.remediations, key=lambda r: r.priority):
            out += [f"### [{r.priority}] {r.title}", "",
                    f"**Affects:** {', '.join(f'`{x}`' for x in r.affected_resources)}", "",
                    r.why_it_matters, ""]
            if r.may_disrupt_workloads:
                out += ["> Warning: this fix can disrupt running workloads. Test it first.", ""]
            out += [f"{i}. {s}" for i, s in enumerate(r.fix_steps, 1)] + [""]
    out += ["## All findings", "", findings_table(findings)]
    if errors:
        out += ["## Checks that could not run", ""] + [f"- {e}" for e in errors] + [""]
    return "\n".join(out)
