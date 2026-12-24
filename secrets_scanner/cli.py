import argparse
import json
import os
import sys
from collections.abc import Iterable
from pathlib import Path

from secrets_scanner.config import CONFIG_NAME, ScanError, load_allowances
from secrets_scanner.detect import Finding
from secrets_scanner.report import as_annotations, as_json, as_text, summary
from secrets_scanner.sources import commit_exists, repo_root, scan_files, scan_git


def select(findings: Iterable[Finding], base: Path) -> list[Finding]:
    allowances = load_allowances(base / CONFIG_NAME)
    unique = {}
    for finding in findings:
        if not any(allowance.covers(finding) for allowance in allowances):
            key = (finding.rule, finding.path, finding.secret)
            if finding.rule == "private-key":
                key += (finding.commit, finding.line)
            unique.setdefault(key, finding)
    return list(unique.values())


def event_revisions(repo: Path, event: dict) -> list[str]:
    if "pull_request" in event:
        base = event["pull_request"]["base"]["sha"]
        head = event["pull_request"]["head"]["sha"]
        required = [base, head]
    elif event.get("after"):
        base, head = event.get("before", ""), event["after"]
        required = [head]
    else:
        base, head = "", "HEAD"
        required = [head]
    if not all(commit_exists(repo, revision) for revision in required):
        raise ScanError("Commits are missing. Set fetch-depth: 0 on actions/checkout")
    known = base and commit_exists(repo, base)
    return [head, f"^{base}"] if known else [head]


def run_files(args) -> tuple[list[Finding], list[str]]:
    base = repo_root(Path.cwd()) or Path.cwd()
    skipped = []
    return select(scan_files(args.paths, base, skipped), base), skipped


def run_git(args) -> tuple[list[Finding], list[str]]:
    base = require_repo()
    return select(scan_git(base, [args.revisions or "--all"], args.staged), base), []


def run_action(args) -> tuple[list[Finding], list[str]]:
    base = require_repo()
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    except (KeyError, OSError, ValueError) as error:
        raise ScanError("The action command only works inside GitHub Actions") from error
    if event.get("deleted"):
        return [], []
    return select(scan_git(base, event_revisions(base, event)), base), []


def require_repo() -> Path:
    base = repo_root(Path.cwd())
    if not base:
        raise ScanError("Run this inside a Git repository")
    return base


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secrets-scanner",
        description="Find API keys, passwords and other secrets before they leak.",
    )
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    commands = parser.add_subparsers(dest="command", required=True)

    files = commands.add_parser("files", help="scan files and folders")
    files.add_argument("paths", nargs="*", type=Path, default=[Path(".")])
    files.set_defaults(handler=run_files)

    history = commands.add_parser("git", help="scan commits, all of them by default")
    group = history.add_mutually_exclusive_group()
    group.add_argument("revisions", nargs="?", help="for example main..HEAD")
    group.add_argument("--staged", action="store_true", help="scan only staged changes")
    history.set_defaults(handler=run_git)

    action = commands.add_parser("action", help="scan the commits of a GitHub Actions event")
    action.set_defaults(handler=run_action)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings, skipped = args.handler(args)
    except ScanError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    if args.json:
        print(as_json(findings))
    elif findings:
        print(as_annotations(findings) if args.command == "action" else as_text(findings))
    print(summary(findings), file=sys.stderr if args.json else sys.stdout)
    for path in skipped:
        print(f"Skipped {path}, it is larger than 5 MB", file=sys.stderr)
    return 1 if findings else 0
