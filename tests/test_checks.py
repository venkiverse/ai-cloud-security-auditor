"""Unit tests with in-memory fake AWS clients (no AWS account or network needed)."""
import datetime as dt
from types import SimpleNamespace

from auditor import checks
from auditor.ai_report import build_prompt, redact
from auditor.report import render


class ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeS3:
    def __init__(self, buckets):
        self.buckets = buckets  # name -> dict(pab=..., public=..., encrypted=...)

    def list_buckets(self):
        return {"Buckets": [{"Name": n} for n in self.buckets]}

    def get_public_access_block(self, Bucket):
        pab = self.buckets[Bucket]["pab"]
        if pab is None:
            raise ClientError("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": pab}

    def get_bucket_policy_status(self, Bucket):
        if self.buckets[Bucket]["public"] is None:
            raise ClientError("NoSuchBucketPolicy")
        return {"PolicyStatus": {"IsPublic": self.buckets[Bucket]["public"]}}

    def get_bucket_encryption(self, Bucket):
        if not self.buckets[Bucket]["encrypted"]:
            raise ClientError("ServerSideEncryptionConfigurationNotFoundError")
        return {}


class FakeEC2:
    def __init__(self, groups, ebs_default=True):
        self.groups, self.ebs_default = groups, ebs_default

    def describe_security_groups(self):
        return {"SecurityGroups": self.groups}

    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": self.ebs_default}


class FakeIAM:
    def __init__(self, summary=None, users=None, policies=None):
        self.summary = summary or {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}
        self.users = users or {}
        self.policies = policies or []

    def get_account_summary(self):
        return {"SummaryMap": self.summary}

    def list_users(self):
        return {"Users": [{"UserName": u} for u in self.users]}

    def get_login_profile(self, UserName):
        if not self.users[UserName]["console"]:
            raise ClientError("NoSuchEntity")
        return {}

    def list_mfa_devices(self, UserName):
        return {"MFADevices": [{}] if self.users[UserName]["mfa"] else []}

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": self.users[UserName].get("keys", [])}

    def list_policies(self, Scope, OnlyAttached):
        return {"Policies": [{"Arn": p["arn"], "DefaultVersionId": "v1"} for p in self.policies]}

    def get_policy_version(self, PolicyArn, VersionId):
        doc = next(p["doc"] for p in self.policies if p["arn"] == PolicyArn)
        return {"PolicyVersion": {"Document": doc}}


class FakeCloudTrail:
    def __init__(self, trails):
        self.trails = trails

    def describe_trails(self, includeShadowTrails):
        return {"trailList": self.trails}

    def get_trail_status(self, Name):
        return {"IsLogging": next(t["logging"] for t in self.trails if t["TrailARN"] == Name)}


def session_with(**clients):
    return SimpleNamespace(client=lambda name, region_name=None: clients[name])


FULL_PAB = dict(BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)


def test_s3_public_bucket_is_critical_and_unblocked_is_medium():
    s3 = FakeS3({
        "public-site": {"pab": None, "public": True, "encrypted": True},
        "half-open": {"pab": None, "public": None, "encrypted": False},
        "locked": {"pab": FULL_PAB, "public": False, "encrypted": True},
    })
    found = {(f.check, f.resource) for f in checks.check_s3_public_buckets(session_with(s3=s3))}
    assert ("s3_public_bucket", "s3://public-site") in found
    assert ("s3_public_access_block_missing", "s3://half-open") in found
    assert ("s3_no_default_encryption", "s3://half-open") in found
    assert not any(r == "s3://locked" for _, r in found)


def test_security_group_ssh_open_and_all_traffic():
    groups = [
        {"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        {"GroupId": "sg-2", "GroupName": "lazy", "IpPermissions": [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
        {"GroupId": "sg-3", "GroupName": "private", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
    ]
    found = checks.check_open_security_groups(session_with(ec2=FakeEC2(groups)), "ap-south-1")
    kinds = {(f.check, f.resource) for f in found}
    assert kinds == {("sg_sensitive_port_open", "sg-1"), ("sg_all_traffic_open", "sg-2")}


def test_root_and_iam_user_checks():
    now = dt.datetime(2026, 12, 4, tzinfo=dt.timezone.utc)
    iam = FakeIAM(
        summary={"AccountAccessKeysPresent": 1, "AccountMFAEnabled": 0},
        users={
            "alice": {"console": True, "mfa": False,
                      "keys": [{"AccessKeyId": "AKIAOLDKEY0001", "Status": "Active",
                                "CreateDate": now - dt.timedelta(days=200)}]},
            "ci-bot": {"console": False, "mfa": False,
                       "keys": [{"AccessKeyId": "AKIANEWKEY0002", "Status": "Active",
                                 "CreateDate": now - dt.timedelta(days=10)}]},
        })
    sess = session_with(iam=iam)
    root = {f.check for f in checks.check_root_account(sess)}
    assert root == {"root_access_keys", "root_no_mfa"}
    users = {(f.check, f.resource) for f in checks.check_iam_users(sess, now=now)}
    assert users == {("iam_user_no_mfa", "iam-user/alice"), ("iam_old_access_key", "iam-user/alice")}


def test_admin_policy_detection():
    iam = FakeIAM(policies=[
        {"arn": "arn:aws:iam::123456789012:policy/god", "doc": {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}},
        {"arn": "arn:aws:iam::123456789012:policy/readonly", "doc": '{"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*"}]}'},
    ])
    found = checks.check_admin_policies(session_with(iam=iam))
    assert [f.resource for f in found] == ["arn:aws:iam::123456789012:policy/god"]


def test_cloudtrail():
    off = FakeCloudTrail([{"TrailARN": "t1", "logging": False, "IsMultiRegionTrail": True}])
    assert checks.check_cloudtrail(session_with(cloudtrail=off), "us-east-1")[0].check == "cloudtrail_disabled"
    single = FakeCloudTrail([{"TrailARN": "t1", "logging": True, "IsMultiRegionTrail": False}])
    assert checks.check_cloudtrail(session_with(cloudtrail=single), "us-east-1")[0].check == "cloudtrail_not_multi_region"
    good = FakeCloudTrail([{"TrailARN": "t1", "logging": True, "IsMultiRegionTrail": True}])
    assert checks.check_cloudtrail(session_with(cloudtrail=good), "us-east-1") == []


def test_run_all_sorts_by_severity_and_survives_failing_check():
    class Broken:
        def __getattr__(self, name):
            raise RuntimeError("AccessDenied")

    sess = session_with(s3=Broken(), iam=FakeIAM(summary={"AccountAccessKeysPresent": 1, "AccountMFAEnabled": 1}),
                        ec2=FakeEC2([], ebs_default=False),
                        cloudtrail=FakeCloudTrail([{"TrailARN": "t", "logging": True, "IsMultiRegionTrail": True}]))
    findings, errors = checks.run_all(sess, ["us-east-1"])
    assert [f.severity for f in findings] == ["CRITICAL", "MEDIUM"]
    assert any("check_s3_public_buckets" in e for e in errors)


def test_account_ids_are_redacted_before_sending_to_llm():
    f = checks.Finding("iam_full_admin_policy", "HIGH", "arn:aws:iam::123456789012:policy/god", "x")
    prompt = build_prompt([f])
    assert "123456789012" not in prompt and "<ACCOUNT_ID>" in prompt
    assert redact("acct 210987654321") == "acct <ACCOUNT_ID>"


def test_render_without_ai():
    f = checks.Finding("root_no_mfa", "CRITICAL", "root", "MFA is not enabled on the root user.")
    md = render([f], ["check_cloudtrail [us-east-1]: AccessDenied"], None)
    assert "CRITICAL: 1" in md and "root_no_mfa" in md and "could not run" in md
