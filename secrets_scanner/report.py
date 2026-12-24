import json
import re

from secrets_scanner.detect import Finding

CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def location(finding: Finding) -> str:
    commit = f" (commit {finding.commit[:10]})" if finding.commit else ""
    return f"{finding.path}:{finding.line}{commit}"


def as_text(findings: list[Finding]) -> str:
    rows = [
        f"{CONTROL.sub('?', location(f))}\n  {f.name}: {CONTROL.sub('?', f.masked)}  [{f.rule}]"
        for f in findings
    ]
    return "\n".join(rows)


def as_json(findings: list[Finding]) -> str:
    fields = ("rule", "name", "path", "line", "commit", "masked")
    return json.dumps([{key: getattr(f, key) for key in fields} for f in findings], indent=2)


def escape(value: str, *, attribute: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if attribute else value


def as_annotations(findings: list[Finding]) -> str:
    return "\n".join(
        f"::error file={escape(f.path, attribute=True)},line={f.line},"
        f"title=Possible secret::{escape(f'{f.name}: {f.masked} [{f.rule}]')}"
        for f in findings
    )


def summary(findings: list[Finding]) -> str:
    if not findings:
        return "No secrets found."
    noun = "secret" if len(findings) == 1 else "secrets"
    return (
        f"Found {len(findings)} possible {noun}. If one is real, cancel it with the service that "
        "issued it. Deleting the line is not enough, because Git keeps old versions."
    )
