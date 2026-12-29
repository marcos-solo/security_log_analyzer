import os
import subprocess

from analyzer import parse_windows_events_xml


WINDOWS_CHANNELS = {"Application", "Security", "System"}
MAX_EVENTS = 500
COMMAND_TIMEOUT_SECONDS = 30


class WindowsLogCollectionError(Exception):
    pass


def collect_windows_logs(channel, hours):
    if os.name != "nt":
        raise WindowsLogCollectionError("Local event log collection is currently supported on Windows only.")
    if channel not in WINDOWS_CHANNELS:
        raise ValueError("Choose Security, System, or Application.")
    if hours not in (1, 6, 24):
        raise ValueError("Choose a collection period of 1, 6, or 24 hours.")

    window_milliseconds = hours * 60 * 60 * 1000
    query = f"*[System[TimeCreated[timediff(@SystemTime) <= {window_milliseconds}]]]"
    command = [
        "wevtutil.exe",
        "qe",
        channel,
        f"/q:{query}",
        "/f:xml",
        f"/c:{MAX_EVENTS}",
        "/rd:true",
    ]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise WindowsLogCollectionError("wevtutil.exe was not found on this Windows system.") from exc
    except subprocess.TimeoutExpired as exc:
        raise WindowsLogCollectionError("Reading the selected event channel timed out.") from exc
    except OSError as exc:
        raise WindowsLogCollectionError(f"Could not start Windows Event Log query: {exc}") from exc

    if completed.returncode != 0:
        message = completed.stderr.strip() or "Windows Event Log query failed."
        if "access is denied" in message.lower():
            message += " Try running the analyzer with administrator permissions."
        raise WindowsLogCollectionError(message)

    return parse_windows_events_xml(completed.stdout)
