import tomllib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from secrets_scanner.detect import Finding

CONFIG_NAME = ".secrets-scanner.toml"


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class Allowance:
    path: str
    reason: str
    rule: str = "*"

    def covers(self, finding: Finding) -> bool:
        return fnmatchcase(finding.path, self.path) and self.rule in ("*", finding.rule)


def load_allowances(file: Path) -> list[Allowance]:
    try:
        data = tomllib.loads(file.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as error:
        raise ScanError(f"Cannot read {file}: {error}") from error
    try:
        allowances = [Allowance(**entry) for entry in data.pop("allow", [])]
    except TypeError as error:
        raise ScanError(f"{file}: each [[allow]] needs a path and a reason") from error
    if data:
        raise ScanError(f"{file}: unknown setting {next(iter(data))}")
    if any(not isinstance(v, str) or not v for a in allowances for v in vars(a).values()):
        raise ScanError(f"{file}: path, reason and rule must be text")
    return allowances
