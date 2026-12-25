"""Run with: python -m unittest"""
import unittest
from datetime import datetime, timedelta, timezone

import firewall_rule_auditor as fw
import iam_policy_linter as iam
import login_anomaly_detector as login
import risk_register as risk
import secret_scanner as secrets
import security_headers_checker as headers
import storage_bucket_auditor as bucket
import tls_expiry_checker as tls


def rule(source, low, high, direction="inbound"):
    return {"name": "r", "direction": direction, "protocol": "tcp",
            "from_port": low, "to_port": high, "source": source}


def event(minute, success, place=(40.2, -111.7)):
    return {"time": datetime(2026, 1, 1) + timedelta(minutes=minute), "user": "ama",
            "success": success, "place": place}


class ToolkitTests(unittest.TestCase):
    def test_iam(self):
        self.assertEqual(iam.lint({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}})[0][0], "CRITICAL")
        self.assertEqual(iam.lint({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}), [])
        self.assertEqual(iam.lint({"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::a/*"}]}), [])

    def test_secrets(self):
        fake = "AKIA" + "ABCDEFGHIJKLMNOP"  # split so that scanners do not flag this file
        self.assertEqual(secrets.scan_text(f"id = {fake}")[0][1], "AWS access key")
        self.assertNotIn(fake, str(secrets.scan_text(fake)))
        self.assertEqual(secrets.scan_text('password = "changeme123"'), [])

    def test_buckets(self):
        safe = dict(name="a", public=False, encrypted=True, versioning=True, logging=True)
        self.assertEqual(bucket.audit(safe), (100, []))
        self.assertEqual(bucket.audit(dict(safe, public=True, data="confidential"))[0], 0)

    def test_firewall(self):
        self.assertEqual(fw.audit_rule(rule("0.0.0.0/0", 22, 22))[0], "CRITICAL")
        self.assertIsNone(fw.audit_rule(rule("0.0.0.0/0", 443, 443)))
        self.assertIsNone(fw.audit_rule(rule("10.0.0.0/8", 22, 22)))
        self.assertIsNone(fw.audit_rule(rule("0.0.0.0/0", 0, 65535, "outbound")))
        self.assertEqual(fw.audit_rule(rule("0.0.0.0/0", 80, 443))[0], "MEDIUM")

    def test_logins(self):
        guesses = [event(i, False) for i in range(5)] + [event(6, True)]
        self.assertEqual(len(login.detect(guesses)), 2)
        accra = (5.6, -0.19)
        self.assertIn("impossible travel", login.detect([event(0, True), event(60, True, accra)])[0][2])
        self.assertEqual(login.detect([event(0, True), event(60 * 24, True, accra)]), [])

    def test_risk(self):
        self.assertEqual(risk.score(5, 5, 0), (25, 25.0, "Critical"))
        self.assertEqual(risk.score(5, 4, 80), (20, 4.0, "Low"))
        with self.assertRaises(ValueError):
            risk.score(6, 1, 0)

    def test_headers(self):
        self.assertEqual(headers.grade({})[:2], (0, "F"))
        full = {h: "x" for h in headers.HEADERS}
        self.assertEqual(headers.grade(full)[:2], (100, "A"))

    def test_tls(self):
        now = datetime(2027, 5, 27, 12, tzinfo=timezone.utc)
        self.assertEqual(tls.days_left("Jun  1 12:00:00 2027 GMT", now), 5)
        self.assertEqual([tls.status(d) for d in (-1, 5, 20, 90)], ["EXPIRED", "URGENT", "RENEW SOON", "OK"])


if __name__ == "__main__":
    unittest.main()
