import unittest
from types import SimpleNamespace
from unittest.mock import patch

from analyzer import parse_windows_events_xml
from machine_logs import collect_windows_logs


EVENT_XML = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
    "<System><EventID>4625</EventID>"
    '<TimeCreated SystemTime="2026-01-01T12:00:00Z"/></System>'
    '<EventData><Data Name="TargetUserName">admin</Data>'
    '<Data Name="IpAddress">192.0.2.15</Data></EventData></Event>'
)


class MachineLogTests(unittest.TestCase):
    def test_parses_windows_event_xml(self):
        records = parse_windows_events_xml(EVENT_XML + EVENT_XML)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].action, "login")
        self.assertEqual(records[0].result, "failed")
        self.assertEqual(records[0].username, "admin")
        self.assertEqual(records[0].source_ip, "192.0.2.15")

    def test_parses_events_inside_existing_xml_container(self):
        records = parse_windows_events_xml(f"<Events>{EVENT_XML}</Events>")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].result, "failed")

    def test_system_timestamp_is_not_overridden_by_event_data(self):
        xml = EVENT_XML.replace(
            '<Data Name="TargetUserName">admin</Data>',
            '<Data Name="Time">1</Data><Data Name="TargetUserName">admin</Data>',
        )
        records = parse_windows_events_xml(xml)
        self.assertEqual(records[0].timestamp.year, 2026)

    @patch("machine_logs.subprocess.run")
    def test_collection_uses_allowlisted_channel_and_bounded_query(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout=EVENT_XML, stderr="")

        records = collect_windows_logs("Security", 1)

        self.assertEqual(len(records), 1)
        command = run.call_args.args[0]
        self.assertEqual(command[2], "Security")
        self.assertIn("/c:500", command)
        self.assertIn("3600000", command[3])
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    @patch("machine_logs.subprocess.run")
    def test_rejects_unapproved_channel_before_running_command(self, run):
        with self.assertRaises(ValueError):
            collect_windows_logs("Microsoft-Windows-Something/Operational", 1)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
