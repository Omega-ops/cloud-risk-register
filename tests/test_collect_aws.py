"""Unit tests for the live AWS collectors in collect.py.

These tests mock subprocess.run (and the AWS CLI lookup) so they run without
the AWS CLI or any AWS account. Run with:

    python3 -m unittest tests.test_collect_aws -v
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import collect  # noqa: E402


REGIONS = ["ap-south-1"]


class _Completed:
    def __init__(self, stdout="{}", returncode=0, stderr=""):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _fake_run(cmd, *args, **kwargs):
    joined = " ".join(str(x) for x in cmd)

    def ok(payload):
        return _Completed(stdout=json.dumps(payload))

    # --- storage ---
    if "list-buckets" in joined:
        return ok({"Buckets": [{"Name": "bucket-1"}]})
    if "get-bucket-location" in joined:
        return ok({"LocationConstraint": "ap-south-1"})
    if "get-bucket-encryption" in joined:
        return ok({"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "alias/k"}}]}})
    if "get-public-access-block" in joined:
        return ok({"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True}})
    if "get-object-lock-configuration" in joined:
        return ok({"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}})
    if "get-bucket-tagging" in joined:
        return ok({"TagSet": [
            {"Key": "Environment", "Value": "prod"},
            {"Key": "Owner", "Value": "team-x"},
            {"Key": "HoldsKycImages", "Value": "true"},
            {"Key": "ApprovedKycExportTarget", "Value": "true"},
        ]})
    if "describe-db-instances" in joined:
        return ok({"DBInstances": [{
            "DBInstanceIdentifier": "db-1",
            "StorageEncrypted": True,
            "KmsKeyId": "alias/db",
            "PubliclyAccessible": False,
        }]})
    if "list-keys" in joined:
        return ok({"Keys": [{"KeyId": "key-1"}]})
    if "list-aliases" in joined:
        return ok({"Aliases": [{"AliasName": "alias/key-1"}]})
    if "get-key-rotation-status" in joined:
        return ok({"KeyRotationEnabled": True})
    if "describe-key" in joined:
        return ok({"KeyMetadata": {"Origin": "AWS_KMS"}})

    # --- network ---
    if "describe-security-groups" in joined:
        return ok({"SecurityGroups": [{
            "GroupId": "sg-1",
            "Tags": [{"Key": "Name", "Value": "app"}],
            "IpPermissions": [{
                "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }]})
    if "list-detectors" in joined:
        return ok({"DetectorIds": ["det-1"]})
    if "list-web-acls" in joined:
        return ok({"WebACLs": [{"Name": "waf-1"}]})
    if "describe-flow-logs" in joined:
        return ok({"FlowLogs": [{"FlowLogId": "fl-1"}]})

    return ok({})


class TestAwsStorageLive(unittest.TestCase):
    def test_missing_cli_raises(self):
        with patch.object(collect, "aws_cli_path", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                collect.collect_aws_storage_live(REGIONS)
            self.assertIn("AWS CLI not found", str(ctx.exception))

    def test_success_shape(self):
        with patch.object(collect, "aws_cli_path", return_value="/usr/bin/aws"):
            with patch.object(collect.subprocess, "run", side_effect=_fake_run):
                data = collect.collect_aws_storage_live(REGIONS)
        self.assertIn("s3_buckets", data)
        self.assertEqual(len(data["s3_buckets"]), 1)
        b = data["s3_buckets"][0]
        self.assertEqual(b["name"], "bucket-1")
        self.assertEqual(b["region"], "ap-south-1")
        self.assertEqual(b["encryption"], "aws:kms")
        self.assertEqual(b["kms_key"], "alias/k")
        self.assertTrue(b["public_access_block"])
        self.assertTrue(b["object_lock"])
        self.assertTrue(b["holds_kyc_images"])
        self.assertTrue(b["approved_kyc_export_target"])
        self.assertEqual(len(data["rds_instances"]), 1)
        self.assertTrue(data["rds_instances"][0]["encrypted"])
        self.assertEqual(len(data["kms_keys"]), 1)
        self.assertEqual(data["kms_keys"][0]["alias"], "alias/key-1")
        self.assertTrue(data["kms_keys"][0]["rotation_enabled"])

    def test_list_buckets_failure_raises(self):
        def failing(cmd, *a, **kw):
            if "list-buckets" in " ".join(str(x) for x in cmd):
                raise RuntimeError("boom")
            return _fake_run(cmd, *a, **kw)
        with patch.object(collect, "aws_cli_path", return_value="/usr/bin/aws"):
            with patch.object(collect.subprocess, "run", side_effect=failing):
                with self.assertRaises(RuntimeError):
                    collect.collect_aws_storage_live(REGIONS)


class TestAwsNetworkLive(unittest.TestCase):
    def test_missing_cli_raises(self):
        with patch.object(collect, "aws_cli_path", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                collect.collect_aws_network_live(REGIONS)
            self.assertIn("AWS CLI not found", str(ctx.exception))

    def test_success_shape(self):
        with patch.object(collect, "aws_cli_path", return_value="/usr/bin/aws"):
            with patch.object(collect.subprocess, "run", side_effect=_fake_run):
                data = collect.collect_aws_network_live(REGIONS)
        self.assertEqual(len(data["security_groups"]), 1)
        sg = data["security_groups"][0]
        self.assertEqual(sg["id"], "sg-1")
        self.assertEqual(sg["region"], "ap-south-1")
        self.assertEqual(sg["ingress"][0]["cidr"], "0.0.0.0/0")
        self.assertEqual(len(data["guardduty"]), 1)
        self.assertTrue(data["guardduty"][0]["enabled"])
        self.assertTrue(data["waf"]["enabled"])
        self.assertEqual(data["waf"]["attached_to"], ["waf-1"])
        self.assertTrue(data["vpc_flow_logs_enabled"])


if __name__ == "__main__":
    unittest.main()
