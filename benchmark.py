import json
import random
import shutil
import string
import subprocess
import sys
import tempfile
import uuid
from collections import Counter
from pathlib import Path

SAMPLES = 50
UPPER = string.ascii_uppercase + "234567"
MIXED = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def build_cases(rng):
    def pick(length, alphabet=MIXED):
        return "".join(rng.choices(alphabet, k=length))

    secrets = {
        "AWS access key": lambda: f'aws_id = "AKIA{pick(16, UPPER)}"',
        "AWS secret key": lambda: f'aws_secret_access_key = "{pick(40, MIXED + "/+")}"',
        "GitHub token": lambda: f'value = "ghp_{pick(36)}"',
        "GitLab token": lambda: f'value = "glpat-{pick(20)}"',
        "Google API key": lambda: f'value = "AIza{pick(35)}"',
        "Slack token": lambda: (
            f'value = "xoxb-{pick(12, string.digits)}-{pick(12, string.digits)}-{pick(24)}"'
        ),
        "Stripe live key": lambda: f'value = "sk_live_{pick(24)}"',
        "npm token": lambda: f'value = "npm_{pick(36)}"',
        "Password in a URL": lambda: f'url = "postgres://app:{pick(16)}@db.internal/main"',
        "Assigned password": lambda: f'db_password = "{pick(14, MIXED + "!%&*")}"',
        "Unnamed random string": lambda: f'value = "{pick(44)}"',
    }
    ordinary = {
        "UUID": lambda: f'id = "{uuid.UUID(int=rng.getrandbits(128))}"',
        "Git commit": lambda: f'commit = "{pick(40, HEX)}"',
        "Checksum": lambda: f'sha256 = "{pick(64, HEX)}"',
        "Lockfile integrity": lambda: f'"integrity": "sha512-{pick(86)}=="',
        "Environment lookup": lambda: f'api_key = os.environ["API_KEY_{pick(4, UPPER)}"]',
        "Placeholder": lambda: f'password = "your-password-here-{rng.randrange(99)}"',
        "Setting name": lambda: f'token_name = "access_token_v{rng.randrange(9)}"',
    }
    return [
        (group, name, make())
        for group, makers in (("secret", secrets), ("ordinary", ordinary))
        for name, make in makers.items()
        for _ in range(SAMPLES)
    ]


def run_ours(folder):
    command = [sys.executable, "-m", "secrets_scanner", "--json", "files", folder]
    result = subprocess.run(command, capture_output=True, check=False)
    return {Path(finding["path"]).name for finding in json.loads(result.stdout)}


def run_gitleaks(folder):
    with tempfile.TemporaryDirectory() as output:
        report = Path(output) / "report.json"
        command = ["gitleaks", "dir", folder, "--no-banner", "--exit-code", "0"]
        command += ["--report-format", "json", "--report-path", report]
        subprocess.run(command, capture_output=True, check=True)
        return {Path(finding["File"]).name for finding in json.loads(report.read_text())}


def main():
    cases = build_cases(random.Random(2026))
    with tempfile.TemporaryDirectory() as folder:
        for index, (_, _, text) in enumerate(cases):
            (Path(folder) / f"{index}.py").write_text(text + "\n")
        tools = {"This tool": run_ours(folder)}
        if shutil.which("gitleaks"):
            tools["Gitleaks"] = run_gitleaks(folder)
    scores = Counter()
    for tool, flagged in tools.items():
        for index, (group, name, _) in enumerate(cases):
            scores[tool, group, name] += f"{index}.py" in flagged
    for group, heading in (("secret", "Secrets caught"), ("ordinary", "False alarms")):
        print(f"\n| {heading} | {' | '.join(tools)} |")
        print(f"| --- |{' --- |' * len(tools)}")
        for name in dict.fromkeys(case[1] for case in cases if case[0] == group):
            row = " | ".join(f"{scores[tool, group, name]} of {SAMPLES}" for tool in tools)
            print(f"| {name} | {row} |")


if __name__ == "__main__":
    main()
