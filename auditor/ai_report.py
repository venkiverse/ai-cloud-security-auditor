"""Turn raw findings into a prioritised remediation plan with Claude.

Account IDs are redacted before anything leaves the machine, and the model
only sees the findings list (no credentials, no raw API responses).
"""
from __future__ import annotations

import json
import re
from typing import Literal

import anthropic
from pydantic import BaseModel

from .checks import Finding

MODEL = "claude-opus-5-5"
ACCOUNT_ID = re.compile(r"\b\d{12}\b")

SYSTEM_PROMPT = """You are a cloud security engineer reviewing an automated, read-only AWS \
configuration scan for the account owner, who wants to harden their own account.

Group related findings, rank them by real-world risk (exposure to the internet and \
privilege level matter more than the raw severity label), and give concrete fix steps \
for each: AWS console steps or AWS CLI commands the owner can run. Prefer the least \
disruptive fix and say when a fix could break a running workload. Do not invent \
findings that are not in the input. Account IDs appear as <ACCOUNT_ID>; keep them redacted."""


class Remediation(BaseModel):
    title: str
    priority: Literal["P1", "P2", "P3"]
    affected_resources: list[str]
    why_it_matters: str
    fix_steps: list[str]
    may_disrupt_workloads: bool


class SecurityReport(BaseModel):
    risk_score: int  # 0 (no issues) .. 100 (critical exposure)
    executive_summary: str
    remediations: list[Remediation]
    quick_wins: list[str]


def redact(text: str) -> str:
    return ACCOUNT_ID.sub("<ACCOUNT_ID>", text)


def build_prompt(findings: list[Finding]) -> str:
    payload = json.dumps([f.to_dict() for f in findings], indent=2, sort_keys=True)
    return redact(f"Scan findings ({len(findings)} total):\n\n{payload}")


def generate_report(findings: list[Finding], client: anthropic.Anthropic | None = None) -> SecurityReport | None:
    """Returns the AI report, or None if the model declined (caller falls back to the rule-based report)."""
    client = client or anthropic.Anthropic()
    response = client.messages.parse(
        model=MODEL,
        max_tokens=16000,
        output_config={"effort": "high"},
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": build_prompt(findings)}],
        output_format=SecurityReport,
    )
    if response.stop_reason == "refusal":
        return None
    return response.parsed_output
