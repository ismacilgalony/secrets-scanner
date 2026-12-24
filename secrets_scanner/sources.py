import os
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path

from secrets_scanner.config import ScanError
from secrets_scanner.detect import Finding, scan_text

MAX_FILE_BYTES = 5 * 1024 * 1024
HUNK = re.compile(rb"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
COMMIT = b"\x00commit "
DIFF_OPTIONS = [
    "--unified=0",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--src-prefix=a/",
    "--dst-prefix=b/",
]


def git(repo: Path, *arguments: str) -> bytes:
    try:
        result = subprocess.run(["git", "-C", repo, *arguments], capture_output=True, check=False)
    except OSError as error:
        raise ScanError(f"Cannot run git: {error}") from error
    if result.returncode:
        raise ScanError(f"git failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def repo_root(start: Path) -> Path | None:
    try:
        return Path(os.fsdecode(git(start, "rev-parse", "--show-toplevel").rstrip(b"\n")))
    except ScanError:
        return None


def list_files(target: Path) -> Iterator[Path]:
    if not target.is_dir():
        if not target.exists():
            raise ScanError(f"No such file or folder: {target}")
        yield target
    elif repo_root(target):
        listed = git(target, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        for name in sorted(set(listed.split(b"\0")) - {b""}):
            yield target / os.fsdecode(name)
    else:
        for folder, _, names in os.walk(target):
            yield from (Path(folder) / name for name in sorted(names))


def display_path(file: Path, base: Path) -> str:
    absolute = Path(os.path.abspath(file))
    if absolute.is_relative_to(base):
        absolute = absolute.relative_to(base)
    return absolute.as_posix()


def scan_files(targets: list[Path], base: Path, skipped: list[str]) -> Iterator[Finding]:
    for target in targets:
        for file in list_files(target):
            if file.is_symlink() or not file.is_file():
                continue
            path = display_path(file, base)
            try:
                if file.stat().st_size > MAX_FILE_BYTES:
                    skipped.append(path)
                    continue
                content = file.read_bytes()
            except OSError as error:
                raise ScanError(f"Cannot read {path}: {error.strerror}") from error
            if b"\0" in content[:8000]:
                continue
            yield from scan_text(path, content.decode(errors="replace"))


def read_path(line: bytes) -> str:
    raw = line[4:].rstrip(b"\n").removesuffix(b"\t")
    if raw.startswith(b'"') and raw.endswith(b'"'):
        raw = raw[1:-1].decode("unicode_escape").encode("latin-1", errors="replace")
    return raw.removeprefix(b"b/").decode(errors="replace")


def scan_patch(lines: Iterator[bytes]) -> Iterator[Finding]:
    commit = path = ""
    old_left = new_left = start = 0
    added = []
    for line in lines:
        if line.startswith(b"\\"):
            continue
        if old_left or new_left:
            if line.startswith(b"-"):
                old_left -= 1
            else:
                new_left -= 1
                added.append(line[1:].rstrip(b"\n"))
            if added and not (old_left or new_left):
                text = b"\n".join(added).decode(errors="replace")
                yield from scan_text(path, text, start, commit)
                added = []
        elif line.startswith(COMMIT):
            commit = line[len(COMMIT) :].strip().decode()
        elif line.startswith(b"+++ "):
            path = read_path(line)
        elif header := HUNK.match(line):
            old_left = int(header[1] or 1)
            new_left = int(header[3] or 1)
            start = int(header[2])


def scan_git(repo: Path, revisions: list[str], staged: bool = False) -> Iterator[Finding]:
    if any(revision.startswith("-") and revision != "--all" for revision in revisions):
        raise ScanError("A revision cannot start with a dash")
    if staged:
        arguments = ["diff", "--cached", *DIFF_OPTIONS]
    else:
        arguments = ["log", "--patch", "--reverse", "--diff-merges=first-parent"]
        arguments += ["--format=%x00commit %H", *DIFF_OPTIONS, *revisions]
    command = ["git", "-C", repo, "-c", "core.quotePath=false", *arguments, "--"]
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE)
    except OSError as error:
        raise ScanError(f"Cannot run git: {error}") from error
    with process:
        yield from scan_patch(process.stdout)
    if process.returncode:
        raise ScanError("git could not read those commits")


def commit_exists(repo: Path, revision: str) -> bool:
    command = ["git", "-C", repo, "cat-file", "-e", f"{revision}^{{commit}}"]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0
