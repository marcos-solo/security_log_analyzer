import html
import json
from datetime import datetime, timezone
from pathlib import Path


def finding_dict(finding):
    return {
        "severity": finding.severity,
        "title": finding.title,
        "description": finding.description,
        "count": finding.count,
        "evidence": finding.evidence,
    }


def result_dict(result):
    return {
        "source": result.source,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "record_count": result.record_count,
        "finding_count": len(result.findings),
        "findings": [finding_dict(finding) for finding in result.findings],
    }


def infer_format(path, override):
    if override:
        return override
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".html":
        return "html"
    if suffix == ".md":
        return "md"
    raise ValueError("cannot infer report format; use --format")


def write_report(result, path, format_override=None):
    path = Path(path)
    report_format = infer_format(path, format_override)
    data = result_dict(result)

    if report_format == "json":
        content = json.dumps(data, indent=2, ensure_ascii=False)
    elif report_format == "md":
        lines = [
            "# Security Log Analysis Report",
            "",
            f"- Source: `{data['source']}`",
            f"- Records: {data['record_count']}",
            f"- Findings: {data['finding_count']}",
            "",
        ]
        for finding in data["findings"]:
            lines.extend([
                f"## [{finding['severity'].upper()}] {finding['title']}",
                "",
                finding["description"],
                "",
                "### Evidence",
                "",
            ])
            lines.extend(f"- `{item}`" for item in finding["evidence"])
            lines.append("")
        content = "\n".join(lines)
    else:
        rows = []
        for finding in data["findings"]:
            evidence = "".join(
                f"<li><code>{html.escape(str(item))}</code></li>" for item in finding["evidence"]
            )
            rows.append(
                "<tr>"
                f"<td>{html.escape(finding['severity'].upper())}</td>"
                f"<td>{html.escape(finding['title'])}</td>"
                f"<td>{html.escape(finding['description'])}</td>"
                f"<td><ul>{evidence}</ul></td>"
                "</tr>"
            )
        content = (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Security Log Analysis Report</title>"
            "<style>body{font-family:Arial,sans-serif;max-width:1100px;margin:auto}"
            "table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;"
            "padding:8px;text-align:left}code{word-break:break-all}</style></head><body>"
            "<h1>Security Log Analysis Report</h1>"
            f"<p>Source: {html.escape(data['source'])}<br>Records: {data['record_count']} "
            f"<br>Findings: {data['finding_count']}</p>"
            "<table><tr><th>Severity</th><th>Title</th><th>Description</th><th>Evidence</th></tr>"
            + "".join(rows)
            + "</table></body></html>"
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
