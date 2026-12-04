# AI Cloud Security Auditor

A read-only AWS security scanner that finds common misconfigurations and uses Claude to turn them into a prioritised, step-by-step remediation plan.

## What it checks

| Area | Check | Severity |
| --- | --- | --- |
| S3 | Public bucket policy | Critical |
| S3 | Block Public Access not fully on · no default encryption | Medium · Low |
| EC2 | Security group open to the internet on all traffic | Critical |
| EC2 | SSH, RDP or database ports open to 0.0.0.0/0 or ::/0 | High |
| EC2 | EBS encryption-by-default off | Medium |
| IAM | Root access keys · root without MFA | Critical |
| IAM | Console users without MFA · customer policies granting `*:*` | High |
| IAM | Active access keys older than 90 days | Medium |
| CloudTrail | No trail logging · no multi-region trail | High · Medium |

## How it works

1. **Scan:** Python and boto3 call only List/Get/Describe APIs, so the scanner runs under the AWS managed `SecurityAudit` policy and can't change anything.
2. **Redact:** 12-digit AWS account IDs are replaced with `<ACCOUNT_ID>` before any data leaves your machine. Access keys are reduced to their last 4 characters.
3. **Analyse:** Claude (`claude-opus-5-5`, structured outputs with Pydantic) groups the findings and ranks them by real exposure. It writes fix steps with console or CLI commands and flags fixes that could break running workloads.
4. **Report:** The tool writes a Markdown report. If Claude is unavailable or declines, it falls back to the rule-based findings table, so the scan never depends on the LLM.
5. **CI gate:** `--fail-on HIGH` exits with code 1 when serious findings exist, so you can block a pipeline.

## Run it

```bash
pip install -r requirements.txt
ant auth login            # or set ANTHROPIC_API_KEY
python -m auditor --profile my-readonly-profile --regions us-east-1 ap-south-1 --out report.md
python -m auditor --no-ai --fail-on HIGH   # rule-based only, for CI
```

Use an IAM role or user with only the `SecurityAudit` managed policy attached.

## Tests

```bash
python -m pytest -q
```

The tests use in-memory fake AWS clients, so they need no AWS account and no network.
