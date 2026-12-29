import os
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree

from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from analyzer import analyze_file, analyze_records
from machine_logs import WindowsLogCollectionError, collect_windows_logs
from models import AnalysisResult
from report import result_dict


ALLOWED_EXTENSIONS = {".csv", ".evtx", ".json", ".jsonl", ".log", ".ndjson", ".txt"}
MAX_UPLOAD_BYTES = 32 * 1024 * 1024
STARTUP_CHANNELS = ("Security", "System", "Application")
STARTUP_LOOKBACK_HOURS = 24
STARTUP_SCAN = None

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES


@app.context_processor
def inject_platform_support():
    return {"windows_supported": os.name == "nt"}


def finding_guidance(title):
    guidance = {
        "Possible brute-force attack": (
            "Check whether the source is expected. Review authentication records and "
            "consider blocking the source or enforcing stronger rate limits."
        ),
        "Account used from multiple IP addresses": (
            "Verify the sign-ins with the account owner and compare them with expected "
            "VPN, proxy, and travel activity."
        ),
        "Login outside normal hours": (
            "Confirm whether the user or a scheduled service was expected to sign in "
            "at that time."
        ),
        "Possible web scanning or enumeration": (
            "Review the requested paths and surrounding web-server events. Add defensive "
            "rate limits if the activity is not expected."
        ),
        "Privilege or account change activity": (
            "Confirm that the change was approved and made by an authorized administrator."
        ),
        "Suspicious process execution": (
            "Review the process tree and host telemetry. Do not run or open the flagged "
            "command; isolate the host only if your incident-response process calls for it."
        ),
    }
    return guidance.get(title, "Review the related events and confirm whether the activity is expected.")


def channel_summary(channel, records):
    timestamps = [record.timestamp.astimezone(timezone.utc) for record in records]
    return {
        "channel": channel,
        "event_count": len(records),
        "oldest": min(timestamps).strftime("%Y-%m-%d %H:%M:%S UTC") if timestamps else None,
        "newest": max(timestamps).strftime("%Y-%m-%d %H:%M:%S UTC") if timestamps else None,
    }


def collect_startup_snapshot():
    records = []
    collected_channels = []
    channel_stats = []
    errors = []

    if os.name != "nt":
        return {
            "result": AnalysisResult(
                source="Windows startup snapshot",
                record_count=0,
                findings=[],
            ),
            "collected_channels": [],
            "channel_stats": [],
            "errors": ["Automatic Windows Event Log collection is only available on Windows."],
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    for channel in STARTUP_CHANNELS:
        try:
            channel_records = collect_windows_logs(channel, STARTUP_LOOKBACK_HOURS)
            records.extend(channel_records)
            collected_channels.append(channel)
            channel_stats.append(channel_summary(channel, channel_records))
        except (ValueError, WindowsLogCollectionError, ElementTree.ParseError) as exc:
            errors.append(f"{channel}: {exc}")

    result = AnalysisResult(
        source=f"Startup snapshot · Last {STARTUP_LOOKBACK_HOURS} hours",
        record_count=len(records),
        findings=analyze_records(records),
    )
    return {
        "result": result,
        "collected_channels": collected_channels,
        "channel_stats": channel_stats,
        "errors": errors,
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }


@app.errorhandler(413)
def upload_too_large(_error):
    return render_template(
        "index.html",
        error=f"File is too large. The maximum upload size is {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
    ), 413


@app.get("/")
def index():
    if STARTUP_SCAN is not None:
        return render_analysis(
            STARTUP_SCAN["result"],
            startup_scan=True,
            collected_channels=STARTUP_SCAN["collected_channels"],
            channel_stats=STARTUP_SCAN["channel_stats"],
            collection_errors=STARTUP_SCAN["errors"],
            completed_at=STARTUP_SCAN["completed_at"],
        )
    return render_template("index.html")


def render_analysis(result, startup_scan=False, collected_channels=None,
                    channel_stats=None, collection_errors=None, completed_at=None):
    findings = [
        {
            "severity": finding.severity,
            "title": finding.title,
            "description": finding.description,
            "count": finding.count,
            "evidence": finding.evidence,
            "guidance": finding_guidance(finding.title),
        }
        for finding in result.findings
    ]
    return render_template(
        "index.html",
        filename=result.source,
        record_count=result.record_count,
        findings=findings,
        startup_scan=startup_scan,
        collected_channels=collected_channels or [],
        channel_stats=channel_stats or [],
        collection_errors=collection_errors or [],
        completed_at=completed_at,
    )


@app.post("/analyze")
def analyze_upload():
    uploaded_file = request.files.get("log_file")
    if uploaded_file is None or not uploaded_file.filename:
        return render_template("index.html", error="Choose a log file to analyze."), 400

    filename = secure_filename(uploaded_file.filename)
    suffix = Path(filename).suffix.lower()
    if not filename or suffix not in ALLOWED_EXTENSIONS:
        return render_template(
            "index.html",
            error="Unsupported file type. Upload CSV, EVTX, JSON, JSONL, LOG, or TXT.",
        ), 400

    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as temporary_file:
            temporary_path = Path(temporary_file.name)
            uploaded_file.save(temporary_file)

        result = analyze_file(temporary_path)
        result.source = filename
    except (ValueError, OSError, ElementTree.ParseError) as exc:
        return render_template("index.html", error=f"Could not analyze this file: {exc}"), 400
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    if request.form.get("download") == "json":
        response = jsonify(result_dict(result))
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{Path(filename).stem or "analysis"}-report.json"'
        )
        return response

    return render_analysis(result)


@app.post("/collect")
def collect_local_logs():
    channel = request.form.get("channel", "")
    try:
        hours = int(request.form.get("hours", ""))
    except ValueError:
        return render_template("index.html", error="Choose a valid collection period."), 400

    try:
        records = collect_windows_logs(channel, hours)
    except (ValueError, WindowsLogCollectionError, ElementTree.ParseError) as exc:
        return render_template("index.html", error=f"Could not collect local logs: {exc}"), 400

    result = AnalysisResult(
        source=f"Windows Event Log · {channel} · last {hours} hour(s)",
        record_count=len(records),
        findings=analyze_records(records),
    )
    return render_analysis(result)


if __name__ == "__main__":
    print("Collecting a bounded 24-hour startup snapshot from Windows event logs...")
    STARTUP_SCAN = collect_startup_snapshot()
    print(
        f"Startup analysis processed {STARTUP_SCAN['result'].record_count} events "
        f"from {len(STARTUP_SCAN['collected_channels'])} channel(s); "
        f"{len(STARTUP_SCAN['result'].findings)} finding(s)."
    )
    for error in STARTUP_SCAN["errors"]:
        print(f"Startup collection warning: {error}")
    print("Security Log Analyzer is available at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
