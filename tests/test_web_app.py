import io
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import web_app
from models import LogRecord
from web_app import app


class WebAppTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_home_page_loads(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Start an analysis", response.data)

    def test_upload_analyzes_log_without_saving_it(self):
        content = (
            b"2026-01-01T12:01:00Z host sshd[100]: Failed password for admin from 192.0.2.10\n"
            b"2026-01-01T12:02:00Z host sshd[101]: Failed password for admin from 192.0.2.10\n"
            b"2026-01-01T12:03:00Z host sshd[102]: Failed password for admin from 192.0.2.10\n"
            b"2026-01-01T12:04:00Z host sshd[103]: Failed password for admin from 192.0.2.10\n"
            b"2026-01-01T12:05:00Z host sshd[104]: Failed password for admin from 192.0.2.10\n"
        )
        response = self.client.post(
            "/analyze",
            data={"log_file": (io.BytesIO(content), "auth.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Possible brute-force attack", response.data)
        self.assertIn(b"Suggested next step", response.data)

    def test_rejects_unsupported_file(self):
        response = self.client.post(
            "/analyze",
            data={"log_file": (io.BytesIO(b"payload"), "payload.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Unsupported file type", response.data)

    def test_json_report_download(self):
        response = self.client.post(
            "/analyze",
            data={
                "download": "json",
                "log_file": (
                    io.BytesIO(b'{"timestamp":"2026-01-01T12:00:00Z","username":"alice","result":"success"}'),
                    "events.json",
                ),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/json", response.content_type)
        self.assertEqual(json.loads(response.data)["record_count"], 1)

    @patch("web_app.collect_windows_logs")
    def test_local_collection_action_analyzes_selected_channel(self, collect):
        collect.return_value = []
        response = self.client.post(
            "/collect",
            data={"channel": "Security", "hours": "6"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Windows Event Log", response.data)
        collect.assert_called_once_with("Security", 6)

    @patch("web_app.collect_windows_logs")
    def test_startup_snapshot_collects_standard_channels_and_correlates(self, collect):
        events = [
            LogRecord(
                timestamp=datetime(2026, 1, 1, 12, minute, tzinfo=timezone.utc),
                source_ip="192.0.2.10",
                username="admin",
                action="login",
                result="failed",
                raw=f"failed login event {minute}",
            )
            for minute in range(5)
        ]
        collect.side_effect = [events, [], []]

        snapshot = web_app.collect_startup_snapshot()

        self.assertEqual(snapshot["result"].record_count, 5)
        self.assertTrue(any(
            finding.title == "Possible brute-force attack"
            for finding in snapshot["result"].findings
        ))
        self.assertEqual(
            [call.args for call in collect.call_args_list],
            [("Security", 24), ("System", 24), ("Application", 24)],
        )
        self.assertEqual(snapshot["channel_stats"][0]["event_count"], 5)
        self.assertEqual(snapshot["channel_stats"][0]["oldest"], "2026-01-01 12:00:00 UTC")
        self.assertEqual(snapshot["channel_stats"][0]["newest"], "2026-01-01 12:04:00 UTC")
        self.assertEqual(snapshot["channel_stats"][1]["event_count"], 0)
        with patch.object(web_app, "STARTUP_SCAN", snapshot):
            response = self.client.get("/")
        self.assertIn(b"AUTOMATIC STARTUP SNAPSHOT", response.data)
        self.assertIn(b"5 event(s)", response.data)
        self.assertIn(b"STARTUP ANALYSIS", response.data)

    @patch("web_app.collect_windows_logs")
    def test_startup_snapshot_displays_partial_collection_errors(self, collect):
        collect.side_effect = [web_app.WindowsLogCollectionError("Access denied"), [], []]

        snapshot = web_app.collect_startup_snapshot()

        self.assertEqual(snapshot["collected_channels"], ["System", "Application"])
        self.assertEqual(snapshot["errors"], ["Security: Access denied"])
        with patch.object(web_app, "STARTUP_SCAN", snapshot):
            response = self.client.get("/")
        self.assertIn(b"Some channels could not be read", response.data)
        self.assertIn(b"Security: Access denied", response.data)


if __name__ == "__main__":
    unittest.main()
