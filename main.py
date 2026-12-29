import argparse
import sys
from pathlib import Path

from analyzer import analyze_file
from report import write_report


def build_parser():
    parser = argparse.ArgumentParser(
        description="Analyze authentication and activity logs for suspicious patterns."
    )
    parser.add_argument(
        "input",
        help="Log file to analyze (JSON, JSONL, CSV, text, syslog, Apache/Nginx, or EVTX)",
    )
    parser.add_argument("-o", "--output", help="Report path (.json, .md, or .html)")
    parser.add_argument("--format", choices=["json", "md", "html"], help="Report format")
    parser.add_argument("--brute-force", type=int, default=5,
                        help="Failed attempts that trigger brute-force detection")
    parser.add_argument("--web-errors", type=int, default=20,
                        help="HTTP 404/401 responses that trigger web scanning detection")
    parser.add_argument("--window", type=int, default=10,
                        help="Detection window in minutes")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"],
                        default="none", help="Exit 1 when findings meet this severity")
    return parser


def severity_rank(severity):
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}[severity]


def main(argv=None):
    args = build_parser().parse_args(argv)

    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 2

    try:
        result = analyze_file(
            input_path,
            brute_force_threshold=args.brute_force,
            web_error_threshold=args.web_errors,
            window_minutes=args.window,
        )
    except (ValueError, OSError) as exc:
        print(f"Error: could not analyze log: {exc}", file=sys.stderr)
        return 2

    print_report_summary(result)

    if args.output:
        output_path = Path(args.output)
        try:
            write_report(result, output_path, args.format)
            print(f"Report written to {output_path}")
        except (ValueError, OSError) as exc:
            print(f"Error: could not write report: {exc}", file=sys.stderr)
            return 2

    if args.fail_on != "none":
        threshold = severity_rank(args.fail_on)
        if any(severity_rank(finding.severity) >= threshold for finding in result.findings):
            return 1
    return 0


def print_report_summary(result):
    print(f"Analyzed {result.record_count} records")
    print(f"Found {len(result.findings)} suspicious activity patterns")
    for finding in result.findings:
        print(f"[{finding.severity.upper()}] {finding.title}: {finding.description}")


if __name__ == "__main__":
    raise SystemExit(main())
