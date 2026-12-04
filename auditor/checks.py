"""Read-only AWS security checks.

Every check takes a boto3-style session and returns a list of Finding objects.
Checks only call List/Get/Describe APIs, so they run with the AWS managed
`SecurityAudit` policy and never change anything in the account.
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                   1433: "SQL Server", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
KEY_MAX_AGE_DAYS = 90


@dataclass
class Finding:
    check: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    resource: str
    detail: str
    region: str = "global"
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _client_error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None) or {}
    return resp.get("Error", {}).get("Code", "")


# ---------------------------------------------------------------- S3
def check_s3_public_buckets(session) -> list[Finding]:
    s3 = session.client("s3")
    findings: list[Finding] = []
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            fully_blocked = all(pab.get(k) for k in (
                "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        except Exception as exc:  # NoSuchPublicAccessBlockConfiguration
            if _client_error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                raise
            fully_blocked = False

        is_public = False
        try:
            is_public = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
        except Exception as exc:
            if _client_error_code(exc) not in ("NoSuchBucketPolicy", "NoSuchBucket"):
                raise

        if is_public:
            findings.append(Finding("s3_public_bucket", "CRITICAL", f"s3://{name}",
                                    "Bucket policy makes this bucket publicly readable or writable."))
        elif not fully_blocked:
            findings.append(Finding("s3_public_access_block_missing", "MEDIUM", f"s3://{name}",
                                    "S3 Block Public Access is not fully enabled on this bucket."))

        try:
            s3.get_bucket_encryption(Bucket=name)
        except Exception as exc:
            if _client_error_code(exc) != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            findings.append(Finding("s3_no_default_encryption", "LOW", f"s3://{name}",
                                    "No default server-side encryption configured."))
    return findings


# ---------------------------------------------------------------- EC2
def check_open_security_groups(session, region: str) -> list[Finding]:
    ec2 = session.client("ec2", region_name=region)
    findings: list[Finding] = []
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        for perm in sg.get("IpPermissions", []):
            open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
            open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
            if not (open_v4 or open_v6):
                continue
            proto = perm.get("IpProtocol")
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            if proto == "-1":
                findings.append(Finding("sg_all_traffic_open", "CRITICAL", sg["GroupId"],
                                        f"Security group '{sg.get('GroupName')}' allows ALL traffic from the internet.",
                                        region))
                continue
            for port, service in SENSITIVE_PORTS.items():
                if lo is not None and hi is not None and lo <= port <= hi:
                    findings.append(Finding("sg_sensitive_port_open", "HIGH", sg["GroupId"],
                                            f"{service} (port {port}) is open to the internet on "
                                            f"security group '{sg.get('GroupName')}'.",
                                            region, {"from_port": lo, "to_port": hi}))
    return findings


def check_ebs_default_encryption(session, region: str) -> list[Finding]:
    ec2 = session.client("ec2", region_name=region)
    if not ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"):
        return [Finding("ebs_default_encryption_off", "MEDIUM", f"ebs:{region}",
                        "New EBS volumes are not encrypted by default in this region.", region)]
    return []


# ---------------------------------------------------------------- IAM
def check_root_account(session) -> list[Finding]:
    summary = session.client("iam").get_account_summary()["SummaryMap"]
    findings = []
    if summary.get("AccountAccessKeysPresent"):
        findings.append(Finding("root_access_keys", "CRITICAL", "root",
                                "The root user has active access keys."))
    if not summary.get("AccountMFAEnabled"):
        findings.append(Finding("root_no_mfa", "CRITICAL", "root",
                                "MFA is not enabled on the root user."))
    return findings


def check_iam_users(session, now: dt.datetime | None = None) -> list[Finding]:
    iam = session.client("iam")
    now = now or dt.datetime.now(dt.timezone.utc)
    findings: list[Finding] = []
    for user in iam.list_users().get("Users", []):
        name = user["UserName"]
        has_console = True
        try:
            iam.get_login_profile(UserName=name)
        except Exception as exc:
            if _client_error_code(exc) != "NoSuchEntity":
                raise
            has_console = False
        if has_console and not iam.list_mfa_devices(UserName=name).get("MFADevices"):
            findings.append(Finding("iam_user_no_mfa", "HIGH", f"iam-user/{name}",
                                    "Console user has no MFA device."))
        for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
            age = (now - key["CreateDate"]).days
            if key.get("Status") == "Active" and age > KEY_MAX_AGE_DAYS:
                findings.append(Finding("iam_old_access_key", "MEDIUM", f"iam-user/{name}",
                                        f"Active access key is {age} days old (limit {KEY_MAX_AGE_DAYS}).",
                                        evidence={"access_key_id_suffix": key["AccessKeyId"][-4:]}))
    return findings


def _statements(doc) -> Iterable[dict]:
    if isinstance(doc, str):
        doc = json.loads(doc)
    stmts = doc.get("Statement", [])
    return [stmts] if isinstance(stmts, dict) else stmts


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def check_admin_policies(session) -> list[Finding]:
    iam = session.client("iam")
    findings: list[Finding] = []
    for pol in iam.list_policies(Scope="Local", OnlyAttached=True).get("Policies", []):
        version = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
        for stmt in _statements(version["PolicyVersion"]["Document"]):
            if (stmt.get("Effect") == "Allow" and "*" in _as_list(stmt.get("Action", []))
                    and "*" in _as_list(stmt.get("Resource", []))):
                findings.append(Finding("iam_full_admin_policy", "HIGH", pol["Arn"],
                                        "Customer-managed policy grants Action '*' on Resource '*'."))
                break
    return findings


# ---------------------------------------------------------------- Logging
def check_cloudtrail(session, region: str) -> list[Finding]:
    ct = session.client("cloudtrail", region_name=region)
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    logging = [t for t in trails if ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging")]
    if not logging:
        return [Finding("cloudtrail_disabled", "HIGH", f"cloudtrail:{region}",
                        "No CloudTrail trail is logging API activity in this region.", region)]
    if not any(t.get("IsMultiRegionTrail") for t in logging):
        return [Finding("cloudtrail_not_multi_region", "MEDIUM", f"cloudtrail:{region}",
                        "CloudTrail is on, but no trail covers all regions.", region)]
    return []


GLOBAL_CHECKS: list[Callable] = [check_s3_public_buckets, check_root_account,
                                 check_iam_users, check_admin_policies]
REGIONAL_CHECKS: list[Callable] = [check_open_security_groups, check_ebs_default_encryption,
                                   check_cloudtrail]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def run_all(session, regions: list[str]) -> tuple[list[Finding], list[str]]:
    """Run every check. Returns (findings, errors); one failing check never stops the scan."""
    findings: list[Finding] = []
    errors: list[str] = []
    for check in GLOBAL_CHECKS:
        try:
            findings += check(session)
        except Exception as exc:
            errors.append(f"{check.__name__}: {exc}")
    for region in regions:
        for check in REGIONAL_CHECKS:
            try:
                findings += check(session, region)
            except Exception as exc:
                errors.append(f"{check.__name__} [{region}]: {exc}")
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    return findings, errors
