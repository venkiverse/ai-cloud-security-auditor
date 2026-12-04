"""Command line entry point: python -m auditor --profile myprofile --regions us-east-1 ap-south-1"""
from __future__ import annotations

import argparse
import json
import sys

import anthropic
import boto3

from .ai_report import generate_report
from .checks import run_all
from .report import render


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Read-only AWS security audit with an AI remediation plan.")
    p.add_argument("--profile", help="AWS CLI profile (uses the default credential chain if omitted)")
    p.add_argument("--regions", nargs="+", default=["us-east-1"])
    p.add_argument("--out", default="security-report.md")
    p.add_argument("--json", dest="json_out", help="Also write raw findings as JSON")
    p.add_argument("--no-ai", action="store_true", help="Skip the Claude remediation plan")
    p.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                   help="Exit 1 if any finding is at or above this severity (for CI pipelines)")
    args = p.parse_args(argv)

    session = boto3.Session(profile_name=args.profile)
    findings, errors = run_all(session, args.regions)
    print(f"{len(findings)} findings, {len(errors)} checks failed to run.")

    ai = None
    if findings and not args.no_ai:
        try:
            ai = generate_report(findings)
            if ai is None:
                print("Claude declined to write a plan; writing the rule-based report only.")
        except anthropic.AuthenticationError:
            print("No Claude credentials: run `ant auth login` or set ANTHROPIC_API_KEY. Skipping AI plan.")
        except anthropic.APIError as exc:
            print(f"Claude API error ({exc.__class__.__name__}); writing the rule-based report only.")

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(render(findings, errors, ai))
    print(f"Report written to {args.out}")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump([f.to_dict() for f in findings], fh, indent=2)

    if args.fail_on:
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        limit = order.index(args.fail_on)
        if any(order.index(f.severity) <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
