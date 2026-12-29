# Security Log Analyzer

A Python CLI and local web app that detect suspicious patterns in authentication,
web, application, and process logs. The CLI analyzer uses the Python standard
library; the web interface and native EVTX parser have optional dependencies.

## Features

- Brute-force login detection
- Multiple-source IP account activity
- Login activity outside normal hours
- Web scanning and enumeration
- Privilege or account-change events
- Suspicious temporary-path and encoded-PowerShell process activity
- JSON, Markdown, and HTML reports
- CI-friendly `--fail-on` exit codes
- Automatic startup snapshot of recent Windows Security, System, and Application events
- Optional on-demand collection of a selected Windows event channel

## Supported input

- JSON arrays or objects
- JSON Lines (`.jsonl`)
- CSV files, including Windows Event Viewer exports
- Plain text and Linux syslog/auth logs
- Apache and Nginx combined access logs
- Native Windows `.evtx` files

CSV and JSON fields are normalized for common names such as `timestamp`, `time`,
`source_ip`, `src_ip`, `ip`, `username`, `user`, `account`, `action`, `result`,
`status_code`, `process`, and `command`.

## Usage

```powershell
python main.py sample_logs/auth.log
python main.py sample_logs/events.jsonl --output report.md
python main.py sample_logs/access.csv --output report.json --fail-on high
python main.py sample_logs/auth.log --format html --output report.html
python main.py security.evtx --output report.json
python main.py windows-events.csv --output report.md
python main.py access.log --output report.html
```

Native EVTX parsing requires `python_evtx`:

```powershell
pip install -r requirements.txt
```

## Local upload interface

Install the requirements and start the local web interface:

```powershell
pip install -r requirements.txt
python web_app.py
```

Open `http://127.0.0.1:5000` in your browser. The interface accepts the supported
log formats, shows findings and suggested review steps, and can download a JSON
report. Files are held in a temporary location only while they are analyzed and
are removed afterward. The server binds to localhost and limits uploads to 32 MB.
Stop it with `Ctrl+C` when finished.

When started with `python web_app.py` on Windows, the app automatically reads up
to 500 events from each of the Security, System, and Application channels from
the preceding 24 hours, then shows the combined analysis on the home page. If a
channel cannot be read, the other channels are still analyzed and the page shows
the error. It displays each successful channel's event count and oldest/newest
event timestamps so you can verify what was included. Reading Security events
may require administrator permissions.

The **Collect machine logs** form can additionally read up to 500 events from a
selected channel from the last 1, 6, or 24 hours. Collection only runs while the
app is open, is held in memory, and is not saved to disk or sent elsewhere. The
startup snapshot is collected again each time the app is launched.

The report format is inferred from the output extension. Use `--format` to override it.

| Severity threshold | Exit behavior |
| --- | --- |
| `none` | Always exit 0 for successful analysis |
| `low` | Exit 1 for low or higher findings |
| `medium` | Exit 1 for medium or higher findings |
| `high` | Exit 1 for high or critical findings |
| `critical` | Exit 1 only for critical findings |

## Tests

```powershell
python -m unittest discover -s tests -v
```
