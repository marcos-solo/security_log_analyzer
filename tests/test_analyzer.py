import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from analyzer import analyze_records, record_from_mapping
from models import LogRecord


class SecurityLogAnalyzerTests(unittest.TestCase):
    def test_brute_force_detection(self):
        records = [
            LogRecord(
                timestamp=datetime(2026, 1, 1, 12, i, tzinfo=timezone.utc),
                source_ip="192.0.2.10",
                username="admin",
                action="login",
                result="failed",
                raw=f"Failed password for admin from 192.0.2.10 port {i}",
            )
            for i in range(5)
        ]
        findings = analyze_records(records, brute_force_threshold=5, window_minutes=10)
        self.assertTrue(any(f.title == "Possible brute-force attack" for f in findings))

    def test_jsonl_file_analysis(self):
        lines = [
            json.dumps({
                "timestamp": "2026-01-01T23:30:00Z",
                "source_ip": "198.51.100.2",
                "username": "alice",
                "action": "login",
                "result": "success",
            }),
            json.dumps({
                "timestamp": "2026-01-02T01:30:00Z",
                "source_ip": "203.0.113.8",
                "username": "alice",
                "action": "login",
                "result": "success",
            }),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("\n".join(lines), encoding="utf-8")

            from analyzer import analyze_file
            result = analyze_file(path)

        titles = {finding.title for finding in result.findings}
        self.assertIn("Account used from multiple IP addresses", titles)
        self.assertIn("Login outside normal hours", titles)

    def test_suspicious_powershell_detection(self):
        record = record_from_mapping({
            "timestamp": "2026-01-01T12:00:00Z",
            "process": "powershell.exe",
            "command": "powershell.exe -enc ZQBjAGgAbwA=",
        })
        findings = analyze_records([record])
        self.assertTrue(any(f.title == "Suspicious process execution" for f in findings))

    def test_normal_activity_has_no_findings(self):
        record = record_from_mapping({
            "timestamp": "2026-01-01T12:00:00Z",
            "source_ip": "192.0.2.20",
            "username": "alice",
            "action": "login",
            "result": "success",
        })
        self.assertEqual(analyze_records([record]), [])

    def test_apache_access_log_web_enumeration(self):
        records = [
            record_from_mapping({}, (
                '203.0.113.10 - - [01/Jan/2026:12:00:00 +0000] '
                '"GET /admin HTTP/1.1" 404 123'
            ))
            for _ in range(20)
        ]
        findings = analyze_records(records, web_error_threshold=20)
        self.assertTrue(any(f.title == "Possible web scanning or enumeration"
                            for f in findings))

    def test_linux_pam_failure_is_normalized(self):
        record = record_from_mapping({}, (
            "Jan 01 12:00:00 host sshd[123]: "
            "pam_unix(sshd:auth): authentication failure; rhost=198.51.100.5 user=root"
        ))
        self.assertEqual(record.action, "login")
        self.assertEqual(record.result, "failed")
        self.assertEqual(record.source_ip, "198.51.100.5")
        self.assertEqual(record.username, "root")

    def test_windows_security_event_mapping(self):
        record = record_from_mapping({
            "TimeCreated": "2026-01-01T12:00:00Z",
            "EventID": "4625",
            "TargetUserName": "administrator",
            "IpAddress": "192.0.2.44",
        })
        self.assertEqual(record.action, "login")
        self.assertEqual(record.result, "failed")
        self.assertEqual(record.username, "administrator")
        self.assertEqual(record.source_ip, "192.0.2.44")


if __name__ == "__main__":
    unittest.main()
