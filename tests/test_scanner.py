import json
import random
import string
import subprocess

import pytest

from secrets_scanner.cli import main
from secrets_scanner.detect import scan_text

LETTERS = string.ascii_letters + string.digits


def fake(length, alphabet=LETTERS, seed=1):
    return "".join(random.Random(seed).choices(alphabet, k=length))


AWS = "AKIA" + fake(16, string.ascii_uppercase + "234567")

KEYS = {
    "aws-access-key": AWS,
    "github-token": "ghp_" + fake(36),
    "github-fine-grained": "github_pat_" + fake(82),
    "gitlab-token": "glpat-" + fake(20),
    "anthropic-key": "sk-ant-" + "api03-" + fake(90),
    "openai-key": "sk-proj-" + fake(60),
    "google-api-key": "AIza" + fake(35),
    "slack-token": "xoxb-" + fake(40),
    "slack-webhook": "https://hooks.slack.com/services/" + f"T{fake(8)}/B{fake(8)}/{fake(24)}",
    "stripe-key": "sk_live_" + fake(24),
    "sendgrid-key": f"SG.{fake(22)}.{fake(43)}",
    "npm-token": "npm_" + fake(36),
    "pypi-token": "pypi-" + "AgEIcHlwaS5vcmc" + fake(80),
    "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
}


def rules(text, path="app.py"):
    return [finding.rule for finding in scan_text(path, text)]


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME"):
        monkeypatch.setenv(name, "Test")
    for name in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
        monkeypatch.setenv(name, "test@example.com")
    git("init", "-q", "-b", "main")
    return tmp_path


def git(*arguments):
    result = subprocess.run(["git", *arguments], check=True, capture_output=True, text=True)
    return result.stdout.strip()


def commit(file, content):
    file.parent.mkdir(exist_ok=True)
    file.write_text(content)
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    return git("rev-parse", "HEAD")


def scan(capsys, *arguments):
    status = main(["--json", *arguments])
    return status, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("rule", KEYS)
def test_known_keys(rule):
    assert rules(f"value = '{KEYS[rule]}'") == [rule]


def test_passwords():
    password = "Tr0ub4dor" + "&3xyz"
    assert rules(f'db_password = "{password}"') == ["assigned-secret"]
    assert rules(f'{{"password": "{password}"}}', "a.json") == ["assigned-secret"]
    assert rules(f"DB_PASSWORD={password}\nPORT=1", ".env") == ["assigned-secret"]
    assert rules(f"postgres://admin:{password}@db.internal/app") == ["url-password"]
    assert rules(f"blob = '{fake(44)}'") == ["random-string"]


@pytest.mark.parametrize(
    "text",
    [
        "key = 'AKIAIOSFODNN7" + "EXAMPLE'",
        'password = "changeme-please-1"',
        'token = "your-token-goes-here-1"',
        'secret = os.environ["SECRET_KEY_2"]',
        'password = "${DB_PASSWORD_1}"',
        'token_type = "access_token_v2"',
        'secret_name: "projects/app/secrets/db1"',
        "commit = '9fceb02d0ae598e95dc970b74767f19372d61af8'",
        "id = '123e4567-e89b-12d3-a456-426614174000'",
        f'"integrity": "sha512-{fake(86)}"',
        "postgres://postgres:postgres@db/app",
        "postgres://admin:s3cretpw@localhost/app",
        "name = 'testShouldReturnTheRightValueWhenEmpty2'",
        'token = "abc\n12345678"',
    ],
)
def test_ordinary_text_is_ignored(text):
    assert rules(text) == []


def test_allow_marker_covers_one_line():
    text = f"a = '{AWS}'  # secrets-scanner: allow\nb = '{AWS[:-1]}A'"
    (finding,) = scan_text("a.py", text)
    assert finding.line == 2


def test_long_line_is_fast():
    assert rules("password" * 50000 + "a://" * 50000) == []


def test_files_command(repo, capsys):
    (repo / "keys.txt").write_text(f"one\n{AWS}\n")
    (repo / "image.bin").write_bytes(b"\0" + AWS.encode())
    (repo / ".gitignore").write_text("ignored.txt\n")
    (repo / "ignored.txt").write_text(AWS)
    status, findings = scan(capsys, "files")
    assert status == 1
    assert [(f["path"], f["line"]) for f in findings] == [("keys.txt", 2)]


def test_output_never_shows_the_secret(repo, capsys):
    (repo / "keys.txt").write_text(AWS)
    assert main(["files"]) == 1
    output = capsys.readouterr().out
    assert AWS not in output
    assert "AKIA********" in output


def test_history_finds_deleted_secrets(repo, capsys):
    commit(repo / "a.txt", "clean\n")
    leaked = commit(repo / "my folder" / "é.txt", f"x\ny\n{AWS}\n")
    commit(repo / "my folder" / "é.txt", "x\ny\n")
    assert scan(capsys, "files") == (0, [])
    status, (finding,) = scan(capsys, "git")
    assert status == 1
    assert (finding["path"], finding["line"], finding["commit"]) == ("my folder/é.txt", 3, leaked)
    assert scan(capsys, "git", "HEAD~1..HEAD") == (0, [])


def test_history_finds_secrets_added_in_a_merge(repo, capsys):
    commit(repo / "a.txt", "a\n")
    git("checkout", "-q", "-b", "side")
    commit(repo / "b.txt", "b\n")
    git("checkout", "-q", "main")
    commit(repo / "c.txt", "c\n")
    git("merge", "-q", "--no-commit", "side")
    commit(repo / "merged.txt", AWS)
    status, findings = scan(capsys, "git")
    assert [f["path"] for f in findings] == ["merged.txt"]


def test_diff_marker_lookalikes(repo, capsys):
    commit(repo / "a.txt", "-- old\nkeep\n")
    commit(repo / "a.txt", f"++ b/fake.txt\nkeep\n{AWS}")
    _, (finding,) = scan(capsys, "git")
    assert (finding["path"], finding["line"]) == ("a.txt", 3)


def test_staged_changes(repo, capsys):
    commit(repo / "a.txt", "clean\n")
    (repo / "a.txt").write_text(f"clean\n{AWS}\n")
    assert scan(capsys, "git", "--staged") == (0, [])
    git("add", "-A")
    assert scan(capsys, "git", "--staged")[0] == 1


def test_config_allows_paths(repo, capsys):
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "a.txt").write_text(AWS)
    (repo / "b.txt").write_text(AWS)
    config = '[[allow]]\npath = "fixtures/*"\nrule = "aws-access-key"\nreason = "fake"\n'
    (repo / ".secrets-scanner.toml").write_text(config)
    assert [f["path"] for f in scan(capsys, "files")[1]] == ["b.txt"]


@pytest.mark.parametrize("config", ["[[allow]]\npath = '*'", "nope = 1", "broken"])
def test_bad_config_is_an_error(repo, config):
    (repo / ".secrets-scanner.toml").write_text(config)
    assert main(["files"]) == 2


@pytest.mark.parametrize("arguments", [["git", "missing"], ["files", "missing"], ["action"]])
def test_errors_do_not_look_clean(repo, monkeypatch, arguments):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    commit(repo / "a.txt", "a")
    assert main(arguments) == 2


def run_event(repo, monkeypatch, event):
    file = repo.parent / "event.json"
    file.write_text(json.dumps(event))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(file))
    return main(["action"])


def test_action_scans_only_new_commits(repo, monkeypatch, capsys):
    old = commit(repo / "old.txt", AWS)
    clean = commit(repo / "new.txt", "clean\n")
    leaked = commit(repo / "a,b.txt", KEYS["github-token"])

    def pull(base, head):
        return {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}

    assert run_event(repo, monkeypatch, pull(old, clean)) == 0
    assert run_event(repo, monkeypatch, pull(clean, leaked)) == 1
    assert "::error file=a%2Cb.txt,line=1," in capsys.readouterr().out
    assert run_event(repo, monkeypatch, {"before": old, "after": clean}) == 0
    assert run_event(repo, monkeypatch, {"before": "0" * 40, "after": clean}) == 1
    assert run_event(repo, monkeypatch, {"schedule": "0 0 * * *"}) == 1
    assert run_event(repo, monkeypatch, {"before": old, "after": "0" * 40, "deleted": True}) == 0
    assert run_event(repo, monkeypatch, pull("1" * 40, leaked)) == 2
