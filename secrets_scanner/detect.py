import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from secrets_scanner.rules import (
    ASSIGNED,
    ASSIGNED_UNQUOTED,
    KNOWN_KEYS,
    PRIVATE_KEY,
    RANDOM_STRING,
    Rule,
)

ALLOW_MARKER = "secrets-scanner: allow"
MIN_KEY_ENTROPY = 2.5
MIN_ASSIGNED_ENTROPY = 3.0
MIN_RANDOM_ENTROPY = 4.4

PLACEHOLDER = re.compile(
    r"(?i)example|sample|placeholder|change[-_]?me|your[-_]|dummy|redacted|x{4,}|\*{3,}|\.{3}"
    r"|1234567|abcdefg|^<.*>$"
)
DEFAULT_PASSWORD = re.compile(r"(?i)password|passwd|postgres|secret|pass(?:word)?\d{0,3}")
REFERENCE = re.compile(r"[(){}\[\]$<>]|://|%[sd(]|^/|^\.{0,2}/|\w\.\w+\.\w")
WORDS = re.compile(r"[A-Za-z]+\d{0,2}(?:[_./:-]+[A-Za-z]*\d{0,2})*")
CHECKSUM = re.compile(r"(?i)\bsha(?:256|384|512)[-:=]|integrity|checksum|digest")

GENERATED_NAMES = {
    "cargo.lock",
    "composer.lock",
    "gemfile.lock",
    "go.sum",
    "package-lock.json",
    "pipfile.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
}
GENERATED_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".ipynb")
SETTINGS_SUFFIXES = {".cfg", ".conf", ".env", ".ini", ".properties", ".yaml", ".yml"}


@dataclass(frozen=True)
class Finding:
    rule: str
    name: str
    path: str
    line: int
    secret: str
    commit: str = ""

    @property
    def masked(self) -> str:
        if self.rule == PRIVATE_KEY.id:
            return self.secret
        shown = 4 if len(self.secret) >= 16 else 0
        return self.secret[:shown] + "*" * 8


def entropy(text: str) -> float:
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def is_generated(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in GENERATED_NAMES or name.endswith(GENERATED_SUFFIXES)


def is_settings(path: str) -> bool:
    file = PurePosixPath(path)
    return file.suffix.lower() in SETTINGS_SUFFIXES or file.name.lower().startswith(".env")


def looks_assigned(secret: str) -> bool:
    return (
        any(c.isdigit() for c in secret)
        and any(c.isalpha() for c in secret)
        and entropy(secret) >= MIN_ASSIGNED_ENTROPY
        and not WORDS.fullmatch(secret)
        and not REFERENCE.search(secret)
    )


def looks_random(secret: str) -> bool:
    kinds = (str.isupper, str.islower, str.isdigit)
    return all(any(kind(c) for c in secret) for kind in kinds) and (
        entropy(secret) >= MIN_RANDOM_ENTROPY
    )


def line_at(text: str, position: int) -> str:
    end = text.find("\n", position)
    return text[text.rfind("\n", 0, position) + 1 : end if end >= 0 else len(text)]


def candidates(path: str, text: str) -> Iterator[tuple[Rule, str, tuple[int, int]]]:
    for match in PRIVATE_KEY.pattern.finditer(text):
        yield PRIVATE_KEY, match.group(), match.span()
    for rule in KNOWN_KEYS:
        for match in rule.pattern.finditer(text):
            group = match.re.groups
            secret = match.group(group)
            if rule.id == "url-password":
                real = not (REFERENCE.search(secret) or DEFAULT_PASSWORD.fullmatch(secret))
            else:
                real = entropy(secret) >= MIN_KEY_ENTROPY
            if real:
                yield rule, secret, match.span(group)
    if is_generated(path):
        return
    for rule in (ASSIGNED, ASSIGNED_UNQUOTED) if is_settings(path) else (ASSIGNED,):
        for match in rule.pattern.finditer(text):
            if looks_assigned(match["secret"]):
                yield rule, match["secret"], match.span("secret")
    for match in RANDOM_STRING.pattern.finditer(text):
        if looks_random(match["secret"]) and not CHECKSUM.search(line_at(text, match.start())):
            yield RANDOM_STRING, match["secret"], match.span("secret")


def scan_text(path: str, text: str, first_line: int = 1, commit: str = "") -> list[Finding]:
    findings = []
    taken = []
    for rule, secret, (start, end) in candidates(path, text):
        if PLACEHOLDER.search(secret) or any(start < b and end > a for a, b in taken):
            continue
        taken.append((start, end))
        if ALLOW_MARKER not in line_at(text, start):
            number = first_line + text.count("\n", 0, start)
            findings.append(Finding(rule.id, rule.name, path, number, secret, commit))
    return sorted(findings, key=lambda finding: finding.line)
